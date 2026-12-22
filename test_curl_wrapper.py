import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


WRAPPER_SRC = Path(__file__).resolve().parent / "curl_wrapper.sh"


class CurlWrapperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="curl-wrap-test-"))
        self.wrapper = self.tmp / "curl"
        shutil.copy2(WRAPPER_SRC, self.wrapper)
        self.wrapper.chmod(self.wrapper.stat().st_mode | stat.S_IXUSR)

        self.stub = self.tmp / "curl-impersonate"
        self.stub.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
        self.stub.chmod(0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_wrapper(self, args, env_extra=None):
        env = os.environ.copy()
        env.pop("CURL_RAW", None)
        env.pop("CURL_IMPERSONATE", None)
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            [str(self.wrapper)] + args,
            env=env,
            text=True,
            capture_output=True,
            check=True,
        )
        return proc.stdout.splitlines()

    def test_default_get_injects_compressed_and_chrome154(self):
        out = self.run_wrapper(["-sS", "https://example.com"])
        self.assertEqual(
            out,
            ["--compressed", "--impersonate", "chrome154", "-sS", "https://example.com"],
        )

    def test_post_drops_upgrade_insecure_requests(self):
        out = self.run_wrapper(["-X", "POST", "-d", '{"a":1}', "https://api.example.com"])
        self.assertEqual(
            out,
            [
                "--compressed",
                "--impersonate",
                "chrome154",
                "-H",
                "Upgrade-Insecure-Requests:",
                "-X",
                "POST",
                "-d",
                '{"a":1}',
                "https://api.example.com",
            ],
        )

    def test_post_preserves_explicit_upgrade_insecure_requests(self):
        out = self.run_wrapper(["-d", "x=1", "-H", "Upgrade-Insecure-Requests: 1", "https://example.com"])
        self.assertNotIn("Upgrade-Insecure-Requests:", out)
        self.assertEqual(out[:3], ["--compressed", "--impersonate", "chrome154"])

    def test_respects_explicit_compressed_and_impersonate(self):
        out1 = self.run_wrapper(["--no-compressed", "https://example.com"])
        self.assertEqual(out1, ["--impersonate", "chrome154", "--no-compressed", "https://example.com"])

        out2 = self.run_wrapper(["--impersonate", "firefox135", "https://example.com"])
        self.assertEqual(out2, ["--impersonate", "firefox135", "https://example.com"])

    def test_version_and_help_passthrough(self):
        self.assertEqual(self.run_wrapper(["--version"]), ["--version"])
        self.assertEqual(self.run_wrapper(["-V"]), ["-V"])

    def test_custom_profile_env(self):
        out = self.run_wrapper(["https://example.com"], env_extra={"CURL_IMPERSONATE": "chrome136"})
        self.assertEqual(out, ["--compressed", "--impersonate", "chrome136", "https://example.com"])

    def test_curl_raw_uses_system_curl(self):
        proc = subprocess.run(
            [str(self.wrapper), "--version"],
            env={**os.environ, "CURL_RAW": "1"},
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn("curl ", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
