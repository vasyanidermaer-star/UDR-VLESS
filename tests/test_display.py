from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ctl
from vless import config, display, profiles


class DisplayNames(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        config.save(self.root/"config.json",dict(main="first-private",backup="second-private",rail="wgclt1"))
        config.save(self.root/profiles.REGISTRY,{"1":dict(rail="wgclt2",enabled=True,shared=["backup","main"])})

    def test_role_names_persist_and_aliases_resolve_only_to_slots(self):
        data = display.view(self.root)
        self.assertEqual(data["roles"]["1"],["main","backup"])
        changed=display.update(self.root,"1",dict(alias="Home-1",label="Дом",channels={"main":"Запад"}),
                               expected=data["expected"])
        self.assertEqual(display.resolve("HOME-1", self.root),"1")
        self.assertNotIn("private",repr(changed))
        with patch.object(config,"BASE",self.root):
            parser=ctl.argument_parser()
            self.assertEqual(parser.parse_args(["ping","backup","--profile","home-1"]).profile,"1")
            self.assertEqual(parser.parse_args(["profiles","quality","HOME-1"]).id,"1")
        with self.assertRaises(ValueError):
            display.update(self.root,"primary",dict(alias="home-1"))
        with self.assertRaises(ValueError):
            display.update(self.root,"1",dict(alias="other"),expected=data["expected"])
        changed=display.update(self.root,"1",dict(channels={"backup":"Юг"}))
        self.assertEqual(changed["names"]["1"]["channels"],{"main":"Запад","backup":"Юг"})
        display.update(self.root,"primary",dict(alias="office",channels={"backup":"Мост"}))
        cfg=config.read(self.root/"config.json")
        config.save(self.root/"config.json",dict(cfg,backup="replacement"))
        self.assertEqual(display.public(self.root)["primary"]["channels"]["backup"],"Мост")
        display.update(self.root,"primary",dict(alias="",channels={"backup":""}))
        self.assertNotIn("primary",display.public(self.root))

    def test_aliases_are_never_paths_or_internal_slots(self):
        for alias in ("1", "primary","All","wan","-bad","../x","x/y","X"*41,"имя",False):
            with self.assertRaises(ValueError):
                display.normalize({"1":{"alias":alias}})
        for value in ("<img>", "a\nb", "vless://link", "z"*41, "\u202eabc", 19):
            with self.assertRaises(ValueError):
                display.normalize({"primary":{"label":value}})
        for changes in (dict(main="url"),dict(channels={"extra2":"X"}),dict(channels={"wan":"X"})):
            with self.assertRaises(ValueError):
                display.update(self.root,"primary",changes)
        self.assertEqual(display.view(self.root)["names"],{})
