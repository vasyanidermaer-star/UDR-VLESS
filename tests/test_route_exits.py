"""Exercise destination binding, fail-closed routing, caches and policy portability."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_config import MAIN, BACKUP, CFG, with_ipset
from test_routing import query, answer
from vless import (app_restore, chain, config, pin_routes, profiles, route_exits, route_sets,
                   routecheck, routeconfig as policy, routelists, routing, transfer)

URL = "https://example.net/private/feed?credential=fixture"
CHANNEL = "channel:primary:wgclt2"
PIN = "vless:primary:wgclt2:" + chain.node_id(chain.links.parse_vless(BACKUP))
DOMAIN = dict(kind="domain", value="example.com", target=PIN)
COUNTRY = dict(kind="country", value="de", target=CHANNEL)
LIST = dict(kind="list", value=URL, target="wan")


class Destinations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cfg = dict(CFG, main=MAIN, backup=BACKUP, ips=["192.0.2.10", "192.0.2.20"], dns=dict(router=True))
        self.path = self.base / "config.json"
        config.save(self.path, self.cfg)
        self.routes = policy.normalize(dict(assignments=[DOMAIN,COUNTRY,LIST]))

    def test_strict_schema_independent_of_general_mode(self):
        self.assertNotIn("assignments", policy.normalize())
        self.assertTrue(policy.enabled(self.routes))
        self.assertEqual(self.routes, policy.normalize(self.routes))
        self.assertEqual(self.routes["assignments"],[DOMAIN,LIST,COUNTRY])
        self.assertEqual(policy.assignments([dict(DOMAIN,value=".EXAMPLE.COM.")]),[DOMAIN])
        self.assertEqual(policy.assignments([dict(COUNTRY,value="DE")]),[COUNTRY])
        for bad in (None, {}, "DE", [None], [dict(DOMAIN, ip="x")], [dict(DOMAIN,kind="other")],
                    [dict(DOMAIN,target="channel:primary:wgclt2:1")], [dict(DOMAIN,target="vless:1:wgclt2")],
                    [dict(DOMAIN,target="channel:9:wgclt2")], [dict(DOMAIN,target="channel:primary:wan0")],
                    [dict(DOMAIN,target="wan;id")], [dict(DOMAIN,target=True)], [dict(COUNTRY,value="XX")],
                    [dict(LIST,value="http://example.org/file")], [dict(LIST,value="https://127.0.0.1/")],
                    [dict(DOMAIN,value="x;id")], [dict(DOMAIN,value="10.0.0.1")], [DOMAIN,dict(DOMAIN,value="EXAMPLE.COM",target="wan")],
                    [dict(COUNTRY,value=c) for c in sorted(policy.COUNTRIES)[:65]],
                    [dict(DOMAIN,value=str(i)+".test") for i in range(257)]):
            with self.subTest(bad=str(bad)[:80]),self.assertRaises(ValueError):
                policy.normalize(dict(assignments=bad))

    def test_missing_ipset_rejects_assignments_before_saving(self):
        before = self.path.read_bytes()
        with patch("shutil.which", return_value=None), self.assertRaisesRegex(ValueError, "ipset"):
            config.update_routing(self.routes, self.base)
        self.assertEqual(self.path.read_bytes(), before)

    @with_ipset
    def test_atomic_save_stale_targets_and_unrelated_legacy_edit(self):
        original = config.policy_etag(self.cfg)
        config.update_routing(self.routes, self.base, expected=original)
        with self.assertRaises(config.PolicyChanged):
            config.update_routing({}, self.base, expected=original)
        current = config.read(self.path)
        self.assertEqual(current["routing"], self.routes)
        for bad in (PIN[:-1]+"z", PIN.replace("wgclt2","wgclt3"), CHANNEL.replace("primary","1")):
            with self.assertRaises(ValueError):
                config.update_routing(dict(assignments=[dict(DOMAIN,target=bad)]), self.base)
        self.assertEqual(config.read(self.path), current)
        replaced = dict(current, backup=BACKUP.replace(".20:",".22:"),ips=["192.0.2.10","192.0.2.22"])
        config.save(self.path,replaced)
        config.update_routing(dict(self.routes,direct_subnets="1.1.1.1"),self.base)
        with self.assertRaisesRegex(ValueError,"изменился"):
            config.update_routing(dict(assignments=[dict(DOMAIN,value="new.example.com")]), self.base)
        config.update_routing({},self.base)
        self.assertNotIn("assignments",config.read(self.path)["routing"])

    @with_ipset
    def test_export_and_rollback_preserve_local_bindings(self):
        config.update_routing(self.routes, self.base)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.base, "1.6.0-rc.77")
        portable = transfer.export(self.base, "settings")
        self.assertNotIn("credential",json.dumps(portable))
        self.assertNotIn("assignments",portable["routing"])
        restored = transfer._settings(portable,config.read(self.path))
        self.assertEqual(restored["routing"]["assignments"], self.routes["assignments"])
        bundle = transfer.export(self.base, "policy")
        self.assertEqual(transfer._policy(bundle,self.cfg)["routing"],self.routes)
        del bundle["routing"]["assignments"]
        self.assertNotIn("assignments",transfer._policy(bundle,self.cfg)["routing"])

    def test_domains_choose_longest_suffix_learn_ttl_and_never_resurrect_stale_role(self):
        row = dict(DOMAIN, value="www.example.com", target="wan")
        d = policy.normalize(dict(direct_domains="example.com", assignments=[row, DOMAIN]))
        self.assertIsNone(policy.domain_exit("badexample.com",d))
        self.assertEqual(policy.domain_exit("a.www.example.com",d),row)
        self.assertEqual(policy.domain_exit("other.example.com",d),DOMAIN)
        mgr = routing.Manager(self.base,self.base)
        mgr.d = d
        q = query()
        with self.assertRaises(ValueError):
            mgr.learn(q,answer(q,"8.8.8.8"))
        mgr.ready = True
        with patch.object(routelists,"restore") as restore:
            mgr.learn(q,answer(q,"8.8.8.8"))
            self.assertEqual(restore.call_args.args[0],"add "+route_sets.name(row)+" 8.8.8.8 timeout 90 -exist\n")
            q6 = query("a.example.com",28)
            mgr.learn(q6,answer(q6,"2001:4860:4860::8888",ttl=144))
            self.assertIn(route_sets.name(DOMAIN,6)+" 2001:4860:4860::8888 timeout 144",restore.call_args.args[0])
        self.assertEqual(route_sets.name(row),route_sets.name(dict(row,target=CHANNEL)))

    @with_ipset
    def test_profile_follows_active_server_pin_follows_identity(self):
        cfg = dict(self.cfg,_guard_confirmed=True,_exit_active="vlmain",_exit_live=["vlbackup","vlmain"])
        def resolve(target, entry):
            return route_exits.resolve(target,{"primary":entry},self.base)
        self.assertEqual(resolve(PIN,cfg)["dev"],"vlbackup")
        self.assertEqual(resolve(CHANNEL,cfg)["dev"],"vlmain")
        self.assertEqual(resolve(CHANNEL,dict(cfg,_exit_active="vlbackup"))["dev"],"vlbackup")
        moved = chain.exchanged(cfg,"backup","main")
        self.assertEqual(resolve(PIN,moved)["dev"],"vlbackup")
        role = "role:primary:wgclt2:backup"
        self.assertEqual(resolve(role,cfg)["dev"],"vlbackup")
        self.assertEqual(resolve(role,moved)["dev"],"vlmain")
        with self.assertRaises(ValueError):
            config.update_routing(dict(assignments=[dict(DOMAIN,target="role:primary:wgclt2:extra1")]),self.base)
        config.update_routing(dict(assignments=[dict(DOMAIN,target=role)]), self.base)
        self.assertIsNone(resolve(PIN,dict(cfg,_exit_live=["vlmain"])))
        self.assertIsNone(resolve(PIN,dict(cfg,backup=BACKUP.replace(".20:",".21:"))))
        self.assertIsNone(resolve(PIN,dict(cfg,_guard_confirmed=False)))
        self.assertIsNone(resolve(CHANNEL,dict(cfg,_exit_active=None)))
        self.assertIsNone(resolve(CHANNEL,dict(cfg,rail="wgclt5")))
        self.assertEqual(len(set(map(pin_routes.binding,pin_routes.DEVICES))),72)

    @with_ipset
    def test_bindings_cannot_claim_a_disabled_or_shared_server(self):
        row = dict(rail="wgclt3",mark="0x21680000/0x3ffe0000",table=180,wan="eth3",shared=["backup"],enabled=True)
        config.save(self.base / profiles.REGISTRY,{"1":row})
        manual = dict(DOMAIN,target=PIN.replace("primary:wgclt2","1:wgclt3"))
        with self.assertRaises(ValueError):
            config.update_routing(dict(assignments=[manual]),self.base)
        other = dict(DOMAIN,target="channel:1:wgclt3")
        config.update_routing(dict(assignments=[other]),self.base)
        config.save(self.base / profiles.REGISTRY,{"1":dict(row,enabled=False)})
        with self.assertRaises(ValueError):
            config.update_routing(dict(assignments=[dict(other,value="next.com")]),self.base)

    def test_cache_worker_keeps_previous_data_on_failed_refresh_and_does_not_log_urls(self):
        bank = route_sets.Bank(self.base)
        names = {route_sets.name(LIST),route_sets.name(COUNTRY)}
        with patch.object(routelists,"swap") as swap, patch.object(routelists,"download",return_value=["8.8.8.8/32"]) as fetch:
            self.assertFalse(bank.prepare([LIST,COUNTRY],"tunnel","vlmain",set()))
            bank.thread.join(3)
            self.assertEqual(set(bank.prepare([LIST,COUNTRY],"tunnel","vlmain",names)),names)
            self.assertEqual(fetch.call_count,2)
            self.assertEqual({call.args[0] for call in swap.call_args_list},names)
            replacement = route_sets.Bank(self.base)
            replacement.prepare([LIST,COUNTRY],"tunnel",None,set())
            replacement.thread.join(3)
            self.assertEqual(set(replacement.ready),names)
            self.assertEqual(fetch.call_count,2)
            config.refresh_lists(self.base)
            fetch.side_effect = ValueError(URL)
            replacement.prepare([LIST,COUNTRY],"auto","vlmain",names)
            replacement.thread.join(3)
            self.assertEqual(set(replacement.status()["errors"]),names)
            self.assertEqual(set(replacement.ready),names)
            self.assertNotIn("credential",json.dumps(replacement.status()))
            self.assertNotIn("credential",(self.base/route_sets.CACHE).read_text())

    def test_pin_never_overwrites_or_adopts_an_unowned_table_or_mark(self):
        dev = "vlbackup"
        mark, table = pin_routes.binding(dev)
        with patch.object(pin_routes, "_rows",return_value=[{"dev":"other0","dst":"default"}]), \
                patch.object(pin_routes, "_route") as route,patch.object(pin_routes,"_rule") as rule:
            self.assertFalse(pin_routes._install(dev,[],[]))
            self.assertFalse(pin_routes._install(dev,[{"table":str(table)}],[]))
            self.assertFalse(pin_routes._install(dev,[{"fwmark":mark}],[]))
            self.assertFalse(pin_routes._install(dev,[{"fwmark":"0x7d000000","fwmask":"0xff000000"}],[]))
            self.assertFalse(pin_routes._install(dev,[],[mark]))
            route.assert_not_called()
            rule.assert_not_called()

    def test_batch_diagnostics_verify_every_set_and_address_before_using_results(self):
        rows = [dict(DOMAIN, value="test%d.example.com" % i) for i in range(12)]
        keys = [route_sets.name(row) for row in rows]
        d = policy.normalize(dict(assignments=rows))
        answers = ["8.8.8.8 is NOT in set " + key + "." for key in keys]
        answers[-1] = "Warning: 8.8.8.8 is in set " + keys[-1] + "."
        with patch.object(routecheck.subprocess, "run") as run:
            run.return_value.stdout = "ipset> "
            run.return_value.stderr = "\n".join(answers)
            member = routecheck._membership(d, set(keys), ["8.8.8.8"])
            self.assertTrue(member(keys[-1], "8.8.8.8"))
            self.assertFalse(member(keys[0], "8.8.8.8"))
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], ["ipset", "-"])
            self.assertEqual(len(run.call_args.kwargs["input"].splitlines()), len(keys))
            run.return_value.stderr = "\n".join(answers[1:])
            self.assertIs(routecheck._membership(d, set(keys), ["8.8.8.8"]), routecheck.contains)

    def test_diagnostics_follow_actual_pin_and_report_block(self):
        key = route_sets.name(DOMAIN)
        row = dict(set=key, state="ready", device="vlbackup", mark=pin_routes.binding("vlbackup")[0])
        status = dict(ready=True, effective_mode="all", exits=dict(rows=[row]))
        config.save(self.path,dict(self.cfg,routing=self.routes))
        with (patch.object(config,"status", return_value=dict(active="vlmain",routing_status=status)),
              patch.object(routing,"set_names",return_value={key}),
              patch.object(routecheck,"resolve",return_value=["8.8.8.8"]),
              patch.object(routecheck,"contains",return_value=True),
              patch.object(routing.pbr,"_run",return_value="8.8.8.8 dev vlbackup") as call):
            def check():
                return routecheck.check("video.example.com",directory=self.base,runtime=self.base)["rows"][0]
            self.assertEqual(check()["effective"],"vpn")
            self.assertEqual(call.call_args.args[-1],row["mark"])
            call.return_value = "8.8.8.8 dev vlmain"
            self.assertEqual(check()["effective"],"blocked")
            row.update(device=None,mark=None,state="blocked")
            self.assertIsNone(check()["interface"])
