import unittest
from unittest.mock import patch
from vless import diagnostics


class DiagnosticTest(unittest.TestCase):
    @patch("vless.diagnostics.subprocess.run")
    def test_bound_https(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = b"ip=192.0.2.1"
        self.assertEqual(diagnostics.request("vlbackup", "https://1.1.1.1/cdn-cgi/trace"), "ip=192.0.2.1")
        cmd = run.call_args.args[0]
        self.assertIn("if!vlbackup", cmd)
        self.assertIn("--noproxy", cmd)
        self.assertNotIn("-k", cmd)
        with self.assertRaises(ValueError):
            diagnostics.request("eth3", "https://1.1.1.1")
    @patch("vless.diagnostics.bench.snapshot", return_value=((1, 2, 3), 0))
    @patch("vless.diagnostics.request")
    def test_reports(self, request, snap):
        request.side_effect = ["ip=192.0.2.1\n", '{"Status":0,"Answer":[{"type":1,"data":"192.0.2.2"}]}']
        lines = []
        diagnostics.run("backup", lines.append)
        self.assertIn("192.0.2.1", " ".join(lines))
        self.assertIn("192.0.2.2", " ".join(lines))
        self.assertEqual(request.call_args.args[-1], "cloudflare-dns.com:443:1.1.1.1")
