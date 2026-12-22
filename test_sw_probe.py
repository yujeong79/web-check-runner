import http.server
import io
import json
import threading
import unittest
from unittest.mock import patch

import sw_probe


class _ProbeHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Server", "test-edge")
            self.end_headers()
            return
        if self.path == "/missing":
            body = b"<html><title>Not Found</title></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html><head><title>  Hello &amp; World  </title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "nginx/1.25")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestSwProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_extract_title_unescapes_and_collapses_whitespace(self):
        self.assertEqual(
            sw_probe.extract_title("<title>\n  Foo &amp; Bar \t </title>"),
            "Foo & Bar",
        )

    def test_normalize_target(self):
        self.assertEqual(sw_probe.normalize_target("example.com"), ("https://example.com", True))
        self.assertEqual(sw_probe.normalize_target("http://example.com/a", "/b"), ("http://example.com/a/b", False))
        self.assertEqual(sw_probe.normalize_target("# comment"), ("", False))

    def test_probe_live_http_and_404_and_redirect(self):
        base = f"http://127.0.0.1:{self.port}"
        res = sw_probe.probe_target(base)
        self.assertIsNotNone(res)
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["title"], "Hello & World")
        self.assertEqual(res["server"], "nginx/1.25")

        res404 = sw_probe.probe_target(f"{base}/missing")
        self.assertIsNotNone(res404)
        self.assertEqual(res404["status"], 404)
        self.assertEqual(res404["title"], "Not Found")

        res302 = sw_probe.probe_target(f"{base}/redirect", follow_redirects=False)
        self.assertIsNotNone(res302)
        self.assertEqual(res302["status"], 302)
        self.assertEqual(res302["location"], "/ok")

    def test_cli_json_and_filter_codes(self):
        base = f"http://127.0.0.1:{self.port}"
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = sw_probe.main(["--json", "-fc", "404", base, f"{base}/missing"])
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["status"], 200)

    def test_cffi_impersonate_path_invoked_when_available(self):
        called = {}

        class _FakeResp:
            status_code = 200
            url = "https://example.com/"
            content = b"<title>CF Ok</title>"
            headers = {"Server": "cloudflare", "Content-Type": "text/html"}

        class _FakeCFFI:
            @staticmethod
            def request(**kwargs):
                called.update(kwargs)
                return _FakeResp()

        with patch.object(sw_probe, "_cffi_requests", _FakeCFFI):
            res = sw_probe.probe_target("example.com")
        self.assertIsNotNone(res)
        self.assertEqual(called["impersonate"], "chrome")
        self.assertEqual(res["title"], "CF Ok")
        self.assertEqual(res["server"], "cloudflare")


if __name__ == "__main__":
    unittest.main()
