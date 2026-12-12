import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, dns, dnswire, geourl, routeconfig as policy, routing
from test_routing import query, answer


class China(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.manager = routing.Manager(self.base, self.base)
        self.manager.d = policy.normalize(dict(mode="geoip", countries="cn", geourl_cn=True,
                                               tunnel_domains="private.jd.com"))
        self.manager.ready = self.manager.cn_ready = True
        self.manager.domains.names = frozenset(["jd.com", "cn"])

    def test_select_independently(self):
        old = policy.normalize(dict(mode="geoip", countries="cn"))
        self.assertFalse(policy.use_domains(old))
        self.assertEqual(len(policy.list_sources(old)), 1)
        only = policy.normalize(dict(old, geoip_cn=False, geourl_cn=True))
        self.assertEqual(policy.list_sources(only), [])
        self.assertEqual(policy.list_sources(dict(only, countries="cn hk")), [policy.GEO_URL % "hk"])
        self.assertFalse(policy.use_domains(dict(only, countries="hk")))
        for value in (False, 1, "true"):
            with self.assertRaises(ValueError):
                policy.normalize(dict(old, geoip_cn=value))

    def test_dns_suffix_priority_and_fallback(self):
        m = self.manager
        for name, result in [("WWW.jd.com", True), ("jd.com.org", False), ("notjd.com", False),
                             ("private.jd.com", False), ("test.cn", True)]:
            self.assertEqual(m.use_ali(dnswire.question(query(name))[0]), result)
        resolver = dns.Manager(use_ali=m.use_ali)
        resolver.settings = dnswire.normalize({"router": True})
        resolver.active, resolver.wan = "vlmain", "eth3"
        msg = query("www.jd.com")
        with patch.object(dnswire, "query_upstream", side_effect=[OSError(), answer(msg,"8.8.8.8")]) as call:
            resolver.answer(msg,"lo","127.0.0.1")
            self.assertEqual([x.args[:2] for x in call.call_args_list],
                             [(("wan","eth3"),"223.5.5.5"), (("wan","eth3"),"223.6.6.6")])
        with patch("vless.routing.routelists.restore") as restore:
            m.learn(msg, answer(msg,"8.8.8.8"))
            self.assertIn("UVR_CN4", restore.call_args.args[0])
        m.d["mode"] = "only_countries"
        self.assertFalse(m.use_ali(dnswire.question(msg)[0]))

    def test_rules(self):
        for mode in ("geoip", "only_countries"):
            d = dict(self.manager.d, mode=mode, _cn_ready=True, geoip_cn=False)
            args = (d, {"mark":"0x200000/0x3ffe0000"}, ["br0"], [], [], None)
            rules = routing.decision_rules(*args, [], "vlmain")[0]["UVR4C"]
            hit = next(x for x in rules if "UVR_CN4" in x)
            self.assertTrue(hit.endswith("UVR4D" if mode == "geoip" else "RETURN"))
            self.assertFalse(any("UVR_CN4" in x for x in
                                 routing.decision_rules(*args, None, "vlmain")[0]["UVR4C"]))

    def test_refresh_restore_failure(self):
        raw = "".join("server=/%s/114.114.114.114\n" % x for x in
                      ["cn","baidu.com","jd.com","top"] + ["d%d.com" % i for i in range(50000)]).encode()
        def tick(db):
            db.prepare("vlmain","tunnel")
            db.thread.join(10)
            self.assertFalse(db.thread.is_alive())
        db = geourl.Domains(self.base)
        with patch("vless.routelists.fetch",return_value=raw) as fetch:
            tick(db)
            self.assertEqual(db.status()["count"],50003)
            self.assertFalse(db.matches("example.top"))
            db = geourl.Domains(self.base)
            tick(db)
            self.assertTrue(db.matches("www.jd.com"))
            self.assertEqual(fetch.call_count,1)
            config.refresh_lists(self.base)
            fetch.return_value = b"invalid\n"
            tick(db)
            self.assertTrue(db.error)
            self.assertTrue(db.matches("jd.com"))
            self.assertEqual(config.read(db.path)["content"],raw.decode())
