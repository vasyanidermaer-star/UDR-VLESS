from argparse import Namespace
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ctl
from test_config import MAIN, BACKUP, CFG
from vless import config, web, wizard


class Wizard(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "install"
        self.base.mkdir()
        self.answers, self.secrets = self.root / "answers.json", self.root / "private.json"
        self.plan = dict(format="udr-vless-1", rail="wgclt2", web="127.0.0.1", port=4449, method="links")
        self.values = dict(main=MAIN, backup=BACKUP, admin_password="RouterExampleTest")
        config.save(self.answers, self.plan)
        config.save(self.secrets, self.values)

    def args(self, **changes):
        return Namespace(**dict(dict(cmd="setup", answers=self.answers, secrets=self.secrets, port=None,
                                     web=None, rail=None, vps=False, record=None), **changes))

    def test_single_replay_separates_only_one_link(self):
        plan = dict(self.plan, single=True)
        config.save(self.answers, plan)
        config.save(self.secrets, dict(main=MAIN, admin_password=self.values["admin_password"]))
        args = self.args(record=self.root / "saved.json")
        wizard.apply(args)
        with wizard.recording(args, self.base), patch.object(config, "update") as change:
            ctl._setup_channels(args, {})
        change.assert_called_once_with(MAIN, "", single=True)
        self.assertEqual(config.read(args.record), plan)
        self.assertNotIn(MAIN, args.record.read_text())
        config.save(self.secrets, self.values)
        with self.assertRaises(ValueError):
            wizard.apply(self.args())

    def test_public_answers_not_secret_values(self):
        args = self.args(record=self.root / "new.json")
        wizard.apply(args)
        with wizard.recording(args, self.base):
            self.assertEqual(args.supplied, self.values)
        self.assertEqual(config.read(args.record), self.plan)
        self.assertEqual(args.record.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(MAIN, args.record.read_text())
        self.assertNotIn("RouterExample", args.record.read_text())
        with self.assertRaises(FileExistsError), wizard.recording(args, self.base):
            self.fail("overwrote the prior recording")
        self.assertEqual(config.read(args.record), self.plan)

    def test_failures_do_not_leave_records_or_delete_replacements(self):
        args = self.args(record=self.root / "new.json")
        wizard.apply(args)
        with self.assertRaises(KeyboardInterrupt), wizard.recording(args, self.base):
            raise KeyboardInterrupt
        self.assertFalse(args.record.exists())
        with self.assertRaises(KeyboardInterrupt), wizard.recording(args, self.base):
            config.save(args.record, {"changed": True})
            raise KeyboardInterrupt
        self.assertEqual(config.read(args.record), {"changed": True})
        args.record = self.base / "config.json"
        with self.assertRaises(ValueError), wizard.recording(args, self.base):
            pass

    def test_reject_arbitrary_fields_mixed_options_vps_and_invalid_destinations(self):
        for changed in (dict(rail="../dummy"), dict(port=True), dict(method="extra"), dict(web="1.1.1.1"),
                        dict(web=None, method="panel"), dict(backup=BACKUP), dict(method="vps")):
            config.save(self.answers, dict(self.plan, **changed))
            with self.assertRaises(ValueError):
                wizard.apply(self.args())
        config.save(self.answers, self.plan)
        for kwargs in (dict(web="127.0.0.1"), dict(port=4445), dict(rail="wgclt1"),
                       dict(vps=True), dict(answers=None)):
            with self.assertRaises(ValueError):
                wizard.apply(self.args(**kwargs))

    def test_private_input_is_regular_unique_owned_and_restricted(self):
        self.secrets.chmod(0o644)
        with self.assertRaises(ValueError):
            wizard.apply(self.args())
        self.secrets.chmod(0o600)
        self.secrets.write_text('{"main":"a","main":"b"}')
        with self.assertRaises(ValueError):
            wizard.apply(self.args())
        other = self.root / "link"
        other.symlink_to(self.answers)
        with self.assertRaises(ValueError):
            wizard.apply(self.args(answers=other, secrets=None))
        config.save(self.secrets, dict(self.values, backup="not a valid link"))
        with self.assertRaisesRegex(ValueError, "ссылки"):
            wizard.apply(self.args())

    def test_no_prompts_or_secrets_in_output(self):
        args = self.args()
        output = io.StringIO()
        with patch.object(ctl, "BASE", self.base), patch.object(ctl, "choose_rail", return_value=CFG), \
                patch.object(ctl, "secret", side_effect=AssertionError), patch.object(config, "check"), \
                patch.object(ctl, "_install_route", return_value=CFG), patch.object(config, "update") as change, \
                patch.object(ctl.socket, "socket"), patch.object(ctl.subprocess, "check_output", return_value=""), \
                contextlib.redirect_stdout(output):
            ctl.setup(args)
        change.assert_called_once_with(MAIN, BACKUP)
        self.assertTrue(web.verify_password(self.base, self.values["admin_password"]))
        for value in self.values.values():
            self.assertNotIn(value, output.getvalue())

    def test_dry_run_no_files_or_services(self):
        args = self.args(dry_run=True, record=self.root / "new.json")
        with patch.object(ctl, "BASE", self.base), patch.object(wizard, "inspect", return_value={"ok": True}), \
                patch.object(ctl, "service", side_effect=AssertionError), patch("builtins.print"):
            ctl.setup(args)
        self.assertFalse(args.record.exists())
        self.assertFalse(list(self.base.iterdir()))

    def test_vps_replay_still_checks_credentials_interactively(self):
        config.save(self.answers, dict(self.plan, method="vps"))
        args = self.args(secrets=None)
        wizard.apply(args)
        with patch.object(ctl, "setup_vps") as setup:
            ctl._setup_channels(args, {})
        setup.assert_called_once_with()
