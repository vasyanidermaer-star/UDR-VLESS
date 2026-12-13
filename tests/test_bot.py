"""No external Telegram calls. Checks identities, replay guards and conditional swaps."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import backup, bot, config, delivery, integrations, notify, roles

OWNER = "123456789"
VIEWER = "987654321"
TOKEN = "12345678:" + "t" * 36
UUID = "11111111-2222-3333-4444-555555555555"


def endpoint(address):
    return f"vless://{UUID}@{address}:443?type=tcp&security=tls&sni=server.example"


def telegram(chat=OWNER):
    return dict(token=TOKEN, chat=chat, daily=False, weekly=False, wan=False)


def event(chat=OWNER, text="/status", kind="private"):
    return {"message": {"chat": {"type": kind, "id": int(chat)}, "date": int(time.time()),
                        "from": {"id": int(chat), "is_bot": False}, "text": text}}


class BotTest(unittest.TestCase):
    def test_log_only_first_outage_and_recovery(self):
        from unittest.mock import Mock
        stop = Mock()
        stop.is_set.side_effect = [False] * 4 + [True]
        with patch.object(bot, "access", return_value={"id":1}), patch.object(bot, "Bot") as worker, \
                patch.object(bot, "poll", side_effect=[OSError(), OSError(), None, None]):
            worker.return_value.target = {"id":1}
            bot.run(stop, self.root, self.root)
        rows = [r for r in bot.events.recent(directory=self.root) if r["operation"] == "poll"]
        self.assertEqual([r["ok"] for r in rows], [True, False])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "config.json"
        self.cfg = dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="eth3",
                        main=endpoint("192.0.2.1"), backup=endpoint("192.0.2.2"),
                        ips=["192.0.2.1", "192.0.2.2"], recover=60, mtu=1400)
        config.save(self.path, self.cfg)
        notify.configure("telegram", telegram(), self.root)
        self.assertIsNone(bot.access(self.root))
        bot.configure("control", VIEWER, self.root)
        self.bot = bot.Bot(bot.access(self.root), self.root, self.root)

    def test_owner_viewer_rotation_and_off(self):
        self.assertEqual(bot.public(self.root), {"mode": "control", "viewers": 1})
        self.assertNotIn(TOKEN, (self.root / bot.FILE).read_text())
        self.assertNotIn(bot.FILE, backup.PORTABLE_STATE)
        notify.configure("telegram", telegram(), self.root)
        self.assertIsNone(bot.access(self.root))
        bot.configure("read", VIEWER, self.root)
        self.assertEqual(bot.access(self.root)["mode"], "read")
        bot.configure("off", "", self.root)
        self.assertIsNone(bot.access(self.root))
        notify.configure("telegram", telegram("-100987654"), self.root)
        with self.assertRaises(ValueError):
            bot.configure("control", "", self.root)

    @patch.object(delivery, "telegram")
    def test_untrusted_private_group_old_and_forwarded_ignored(self, send):
        old = event()
        old["message"]["date"] -= 300
        mismatch = event()
        mismatch["message"]["from"]["id"] = 2
        forwarded = event()
        forwarded["message"]["forward_origin"] = {"type": "user"}
        for row in (old, mismatch, forwarded, event("111222333"), event(kind="group"), {}, None):
            self.bot.update(row, ["vlmain"])
        send.assert_not_called()
        self.bot.update(event(VIEWER, "/restart main"), ["vlmain"])
        self.assertEqual(send.call_args.args[1], "sendMessage")
        self.assertNotIn("reply_markup", send.call_args.args[2])
        self.assertNotIn("192.0.2.", json.dumps(send.call_args.args[2]))
        self.assertFalse(self.bot.pending)

    @patch.object(integrations, "operate")
    def test_one_time_action_bound_to_owner_and_latest_profile(self, op):
        for command in ("/auto", "/switch backup", "/hold backup", "/restart main", "/route primary auto"):
            reply = self.bot.reply(OWNER, "control", command)
            code = reply["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            self.bot.reply(VIEWER, "read", code, callback=True)
            op.assert_not_called()
            self.bot.reply(OWNER, "control", code, callback=True)
            self.bot.reply(OWNER, "control", code, callback=True)
            self.assertEqual(op.call_count, 1)
            if command == "/hold backup":
                self.assertTrue(op.call_args.args[2]["until_failure"])
                self.assertEqual(op.call_args.args[2]["seconds"], 0)
                self.assertIn("до отказа", reply["text"])
            op.reset_mock()
        self.bot.reply(OWNER, "control", "/switch backup")
        key = self.bot.pending[OWNER]["key"]
        config.save(self.path, dict(self.cfg, recover=120))
        self.bot.reply(OWNER, "control", "yes:" + key, callback=True)
        op.assert_not_called()

    @patch.object(integrations, "operate")
    def test_expired_cancelled_and_revoked(self, op):
        for kind in ("expired", "cancel", "revoked"):
            self.bot.reply(OWNER, "control", "/switch main")
            code = self.bot.pending[OWNER]["key"]
            if kind == "expired":
                self.bot.pending[OWNER]["until"] = 0
            elif kind == "cancel":
                self.bot.reply(OWNER, "control", "no:" + code, callback=True)
            else:
                bot.configure("off", "", self.root)
                bot.configure("control", VIEWER, self.root)
            self.bot.reply(OWNER, "control", "yes:" + code, callback=True)
        op.assert_not_called()

    @patch.object(delivery, "paths", return_value=["vlmain"])
    @patch.object(delivery, "telegram")
    def test_poll_skips_backlog_and_commits_cursor_before_action(self, send, paths):
        send.return_value = [dict(event(), update_id=32)]
        with patch.object(self.bot, "update") as handle:
            bot.poll(self.bot)
            handle.assert_not_called()
            self.assertEqual(send.call_args.args[2]["offset"], -1)
            self.assertEqual(config.read(self.root / bot.OFFSET)["offset"], 33)
            new = dict(event(), update_id=35)
            send.return_value = [dict(event(), update_id=32), new, new]
            handle.side_effect = lambda *a: self.assertEqual(config.read(self.root / bot.OFFSET)["offset"], 36)
            bot.poll(self.bot)
            handle.assert_called_once_with(new, ["vlmain"])
            bot.poll(self.bot)
            self.assertEqual(handle.call_count, 1)

    @patch.object(config, "check")
    def test_swap_verification_and_rollback(self, check):
        with patch.object(roles, "_healthy", return_value=True):
            roles.swap("primary", roles.revision(self.cfg), self.root, self.root)
        current = config.read(self.path)
        self.assertEqual(current["main"], self.cfg["backup"])
        with patch.object(roles, "_healthy", return_value=True):
            with self.assertRaises(ValueError):
                roles.swap("primary", roles.revision(current), self.root, self.root, timeout=0)
        self.assertEqual(config.read(self.path), current)
        with patch.object(roles, "_healthy", return_value=False):
            with self.assertRaises(ValueError):
                roles.swap("primary", roles.revision(current), self.root, self.root)
        self.assertEqual(config.read(self.path), current)

    @patch.object(config, "check")
    def test_concurrent_edit_never_rolled_back(self, check):
        concurrent = dict(self.cfg, recover=150)
        def racing(slot, entry, base, runtime, *, after):
            if after:
                config.save(self.path, concurrent)
                raise ValueError
            return True
        with patch.object(roles, "_healthy", side_effect=racing):
            with self.assertRaises(ValueError):
                roles.swap("primary", roles.revision(self.cfg), self.root, self.root)
        self.assertEqual(config.read(self.path), concurrent)

    def test_status_and_menu_hide_secrets_and_unsafe_input(self):
        public = json.dumps(self.bot.reply(OWNER, "control", "/status"))
        for secret in (UUID, TOKEN, "192.0.2.1", VIEWER):
            self.assertNotIn(secret, public)
        self.assertIsNone(self.bot.reply(OWNER, "control", "arbitrary shell"))
        for command in ("/route primary arbitrary", "/restart", "/swap 88", "/mute 1441", "/delete"):
            with self.assertRaises(ValueError):
                self.bot.reply(OWNER, "control", command)
