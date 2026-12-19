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

    def test_pick_two_roles_rejects_stale_buttons_and_repeat_confirmations(self):
        rows = [dict(link=endpoint("192.0.2."+str(i)), ip="192.0.2."+str(i), mtu=1400) for i in (3,4)]
        cfg = dict(self.cfg, standbys=rows)
        config.save(self.path, cfg)

        def reply(command):
            response = self.bot.reply(OWNER, "control", command, callback=True)
            self.assertNotIn(UUID, json.dumps(response))
            self.assertNotIn("192.0.2.", json.dumps(response))
            return response

        def pick(command, prefix):
            buttons = reply(command)["reply_markup"]["inline_keyboard"]
            for row in buttons:
                for button in row:
                    value = button["callback_data"]
                    self.assertLessEqual(len(value.encode()), 64)
                    if value.startswith(prefix):
                        return value
            self.fail(prefix)

        with patch.object(roles, "swap") as change:
            menu = pick("/menu primary", "/order")
            first = pick(menu, "/order primary extra1 ")
            second = pick(first, "/order primary extra1 extra2 ")
            config.save(self.path, dict(cfg, recover=120))
            for command in (first, second):
                self.assertIn("изменился", reply(command)["text"])
            config.save(self.path, cfg)
            self.assertIn("extra1 ↔ extra2", reply(second)["text"])
            confirm = pick(second, "yes:")
            self.assertIsNone(self.bot.reply(VIEWER, "read", confirm, callback=True))
            change.assert_not_called()
            self.assertIn("принята", reply(confirm)["text"])
            self.assertIn("устарело", reply(confirm)["text"])
            change.assert_called_once_with("primary", roles.revision(cfg), self.root, self.root,
                                           rail="wgclt1", assignment=("extra1", "extra2"))
            confirm = pick("/swap backup extra1", "yes:")
            config.save(self.path, self.cfg)
            self.assertIn("изменился", reply(confirm)["text"])
            self.assertEqual(change.call_count, 1)
            for bad in ("/swap main main", "/swap extra1 backup", "/order missing"):
                with self.assertRaises(ValueError):
                    reply(bad)
            self.assertIn("просмотр", self.bot.reply(VIEWER, "read", "/order primary")["text"])

    def test_delegated_chats_are_explicit_and_groups_are_read_only(self):
        admin, group="666777888","-100111222"
        notify.configure("telegram", dict(telegram(), recipients=[admin, group]),self.root)
        bot.configure("control", VIEWER,self.root)
        private=event(admin)["message"]
        self.assertIsNone(bot._authority(private,private["from"],bot.access(self.root)))
        with self.assertRaises(ValueError):
            bot.configure("control",VIEWER,self.root,admins=group)
        bot.configure("control",VIEWER,self.root,admins=admin,group_read=True)
        target=bot.access(self.root)
        worker=bot.Bot(target,self.root,self.root)
        self.assertEqual(bot._authority(private,private["from"],target),(admin,"control"))
        team=dict(private,chat=dict(type="supergroup",id=int(group)))
        self.assertEqual(bot._authority(team,private["from"],target),(group,"group"))
        self.assertIsNone(bot._authority(team,dict(private["from"],id=42),target))
        self.assertIsNone(worker.reply(group,"group","/restart main"))
        self.assertIsNone(worker.reply(group,"group","/ip"))
        code=worker.reply(admin,"control","/mute 60")["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        worker.reply(OWNER,"control",code,callback=True)
        worker.reply(admin,"control",code,callback=True)
        chats=notify.status(self.root)["targets"]["telegram"]["chats"]
        self.assertIsNone(chats[0]["muted_until"])
        self.assertTrue(chats[1]["muted_until"])
        self.assertIsNone(chats[2]["muted_until"])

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

    def test_route_priority_durations_and_per_chat_grants(self):
        for command in ("/switch main","/route primary backup","/temp main","/hold main"):
            self.bot.reply(OWNER,"control",command)
            fields = self.bot.pending[OWNER]["fields"]
            if command.startswith("/temp"):
                self.assertEqual(fields["seconds"],300)
            else:
                self.assertTrue(fields["until_failure"])
                self.assertEqual(fields["seconds"],0)
        bot.configure("control",VIEWER,self.root,extended=True)
        worker=bot.Bot(bot.access(self.root),self.root,self.root)
        self.assertIn("/service",str(worker.reply(OWNER,"control","/services")))
        for command in ("/restart","/services","/report","/speed"):
            self.assertNotIn("reply_markup",worker.reply(VIEWER,"read",command))
        with patch("vless.bot_tools.service_fields",return_value=dict(action="udr-vless",expected="a"*64)), \
                patch("vless.bot_tools.service") as run:
            worker.reply(OWNER,"control","/restart")
            code=worker.pending[OWNER]["key"]
            worker.reply(OWNER,"control","yes:"+code,True)
            worker.reply(OWNER,"control","yes:"+code,True)
            run.assert_called_once_with(dict(action="udr-vless",expected="a"*64),self.root)
        for command in ("/service ssh","/service pause.bot","/service repair","/service stop.monitor"):
            with self.assertRaises(ValueError):
                worker.reply(OWNER,"control",command)

    def test_private_diagnostic_commands_use_only_fixed_checks(self):
        from vless import active_clients, diagnostics, routecheck, tool_control
        data={"profiles":{"primary":{"ready":True,"enabled":True,"active":"backup","channels":{"backup":{},"main":{}}}}}
        with patch.object(integrations,"snapshot",return_value=data), \
                patch.object(diagnostics,"external_ip",return_value="8.8.8.8") as external, \
                patch.object(tool_control,"request",return_value=dict(https_ms=35,doh=True,udp_dns=True,mtu_ok=True)) as req:
            self.assertIn("8.8.8.x", self.bot.reply(VIEWER,"read","/ip")["text"])
            external.assert_called_with("vlbackup")
            self.assertIn("8.8.8.8",self.bot.reply(OWNER,"control","/ip main")["text"])
            for command in ("/diag backup","/diagnose primary backup"):
                self.assertIn("35 мс",self.bot.reply(VIEWER,"read",command)["text"])
                req.assert_called_with("diagnose",dict(profile="primary",role="backup"),runtime=self.root)
            with self.assertRaises(ValueError):
                self.bot.reply(VIEWER,"read","/ip wan")
            bot.configure("control",VIEWER,self.root,extended=True)
            worker=bot.Bot(bot.access(self.root),self.root,self.root)
            req.return_value=dict(samples=[dict(mbps=42,streams=2)],upload_mbps=35)
            worker.reply(OWNER,"control","/speed main")
            key=worker.pending[OWNER]["key"]
            self.assertIn("42",worker.reply(OWNER,"control","yes:"+key,True)["text"])
            req.assert_called_with("speed",dict(profile="primary",role="main",streams=2,mib=4),runtime=self.root)
        with patch.object(routecheck,"check",return_value=dict(rows=[dict(effective="vpn",reason="PBR",ip="8.8.8.8")])) as check:
            self.bot.reply(OWNER,"control","/domain")
            self.assertIn("VLESS",self.bot.reply(OWNER,"control","example.org")["text"])
            self.assertNotIn("8.8.",self.bot.reply(VIEWER,"read","/check example.org")["text"])
            self.assertEqual(check.call_count,2)
        item=dict(ip="192.168.3.111",profile="1",role="main",tcp=3,udp=4,mac="hidden",name="secret")
        with patch.object(active_clients,"snapshot",return_value={}), \
                patch.object(active_clients,"report",return_value=dict(clients=[item],devices=1,connections=7,limited=True)):
            text=self.bot.reply(VIEWER,"read","/clients")["text"]
            self.assertIn("TCP 3",text)
            self.assertNotIn("111",text)
            self.assertNotIn("hidden",text)
            self.assertIn("192.168.3.111",worker.reply(OWNER,"control","/clients")["text"])

    def test_periods_and_privacy_of_confirmed_report(self):
        import os
        from vless import support
        text=self.bot.reply(OWNER,"control","/stats")["text"]
        for days in (1,7,30):
            self.assertIn(f"{days} дн.",text)
        self.assertIn("30 дн.",self.bot.reply(VIEWER,"read","/week 30")["text"])
        bot.configure("control",VIEWER,self.root,extended=True)
        worker=bot.Bot(bot.access(self.root),self.root,self.root)
        chat=dict(type="private",id=int(OWNER))
        def send(url,form,devices,timeout,fds):
            self.assertEqual(devices,["vlbackup"])
            data=os.pread(fds[0],262144,0)
            self.assertEqual(json.loads(data),{"schema":1,"logs":{}})
            return dict(ok=True,result=dict(chat=chat,document=dict(file_name="udr-vless-support.json",file_size=len(data))))
        with patch.object(support,"cached",return_value=dict(schema=1,logs={})), \
                patch.object(delivery,"paths",return_value=["eth0","vlbackup"]) as paths, \
                patch.object(delivery,"telegram",return_value=chat), patch.object(delivery,"_submit",side_effect=send) as submit:
            worker.reply(OWNER,"control","/report")
            self.assertFalse(submit.called)
            code="yes:"+worker.pending[OWNER]["key"]
            worker.reply(OWNER,"control",code,True)
            worker.reply(OWNER,"control",code,True)
            submit.assert_called_once()
            paths.assert_called_once_with(False,self.root,self.root)
            worker.reply(OWNER,"control","/report")
            bot.configure("off","",self.root)
            worker.reply(OWNER,"control","yes:"+worker.pending[OWNER]["key"],True)
            submit.assert_called_once()

    def test_status_and_menu_hide_secrets_and_unsafe_input(self):
        public = json.dumps(self.bot.reply(OWNER, "control", "/status"))
        for secret in (UUID, TOKEN, "192.0.2.1", VIEWER):
            self.assertNotIn(secret, public)
        self.assertIsNone(self.bot.reply(OWNER, "control", "arbitrary shell"))
        for command in ("/route primary arbitrary", "/restart", "/swap 88", "/mute 1441", "/delete"):
            with self.assertRaises(ValueError):
                self.bot.reply(OWNER, "control", command)
