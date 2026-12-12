from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import lanoffload


class LanOffloadTest(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        work = resources.enter_context(tempfile.TemporaryDirectory())
        self.marker = Path(work) / "ifindex"
        resources.enter_context(patch.object(lanoffload, "STATE", self.marker))
        self.index = resources.enter_context(patch.object(lanoffload, "link_index", return_value="23"))
        self.enabled = resources.enter_context(patch.object(lanoffload, "enabled", return_value=True))
        self.set_feature = resources.enter_context(patch.object(lanoffload, "set_feature"))
        resources.enter_context(patch.object(lanoffload, "affected", return_value=True))
        resources.enter_context(patch.object(lanoffload, "wired_lan", return_value=True))

    def test_apply_records_the_link_before_disabling_ipv4_tso(self):
        self.set_feature.side_effect = lambda _: self.assertEqual(self.marker.read_text(), "23\n")
        lanoffload.apply()
        self.set_feature.assert_called_once_with(False)

    def test_preexisting_disabled_setting_is_not_owned(self):
        self.enabled.return_value = False
        lanoffload.apply()
        lanoffload.restore()
        self.assertFalse(self.marker.exists())
        self.set_feature.assert_not_called()

    def test_restore_only_the_link_the_service_changed(self):
        self.marker.write_text("23\n")
        self.enabled.return_value = False
        lanoffload.restore()
        self.set_feature.assert_called_once_with(True)
        self.assertFalse(self.marker.exists())

    def test_interface_replacement_does_not_inherit_the_marker(self):
        self.marker.write_text("23\n")
        self.index.return_value = "28"
        lanoffload.restore()
        self.set_feature.assert_not_called()
        self.assertFalse(self.marker.exists())


class AffectedDeviceTest(unittest.TestCase):
    @patch.dict(os.environ, {"UDR_VLESS_LAN_TSO_WORKAROUND": "off"})
    @patch.object(lanoffload, "command")
    def test_opt_out_does_not_detect_hardware(self, command):
        self.assertFalse(lanoffload.affected())
        command.assert_not_called()

    @patch.dict(os.environ, {"UDR_VLESS_LAN_TSO_WORKAROUND": "auto"})
    @patch.object(lanoffload, "command")
    def test_automatic_workaround_is_limited_to_the_measured_stack(self, command):
        with tempfile.TemporaryDirectory() as work:
            board = Path(work) / "board.info"
            with patch.object(lanoffload, "BOARD", board):
                board.write_text("board.shortname=UDR7\n")
                command.side_effect = ("6.1.7", "Xray 26.11.9 build")
                self.assertTrue(lanoffload.affected())
                command.side_effect = ("6.1.8",)
                self.assertFalse(lanoffload.affected())
                command.side_effect = ("6.1.7", "Xray 26.12.1 build")
                self.assertFalse(lanoffload.affected())
                board.write_text("board.shortname=UDR\n")
                self.assertFalse(lanoffload.affected())
