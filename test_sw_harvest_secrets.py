import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import sw_harvest_secrets as harvest


class HarvestHelpersTest(unittest.TestCase):
    def test_html_parser_extracts_script_and_preload_urls(self):
        parser = harvest.AssetHTMLParser()
        parser.feed('''
            <script src="/assets/app.js"></script>
            <link rel="modulepreload" href="https://cdn.example.com/chunk.mjs">
            <link rel="stylesheet" href="/assets/app.css">
            <script>window.config={apiKey:"AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}</script>
        ''')
        self.assertEqual(parser.urls, ["/assets/app.js", "https://cdn.example.com/chunk.mjs"])
        self.assertEqual(len(parser.inline), 1)

    def test_source_map_urls_prefers_explicit_relative_mapping(self):
        self.assertEqual(
            harvest.source_map_urls("https://cdn.example.com/a/app.js", "//# sourceMappingURL=../maps/app.js.map"),
            ["https://cdn.example.com/maps/app.js.map"],
        )
        self.assertEqual(
            harvest.source_map_urls("https://cdn.example.com/app.js", "console.log(1)"),
            ["https://cdn.example.com/app.js.map"],
        )

    def test_extract_credentials_deduplicates_and_ignores_large_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.js").write_text('const a="sk-proj-abcdefghijklmnopqrstuvwxyz123456";')
            (root / "b.js").write_text('const b="sk-proj-abcdefghijklmnopqrstuvwxyz123456";')
            google_key = "AIza" + "A" * 35
            (root / "public.txt").write_text(google_key)
            (root / "image.png").write_text("sk-ant-abcdefghijklmnopqrstuvwxyz123456")
            found = harvest.extract_credentials(root)
            self.assertEqual(len(found), 2)
            self.assertIn("sk-proj-abcdefghijklmnopqrstuvwxyz123456", found)
            self.assertIn(google_key, found)
            self.assertNotIn("sk-ant-abcdefghijklmnopqrstuvwxyz123456", found)

    def test_parse_scanner_jsonl_extracts_exact_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gitleaks.json").write_text(json.dumps({
                "Secret": "gsk_abcdefghijklmnopqrstuvwxyz123456",
                "DetectorName": "Groq",
            }))
            found = harvest.parse_scanner_credentials(root)
            self.assertEqual(list(found), ["gsk_abcdefghijklmnopqrstuvwxyz123456"])

    def test_parse_scanner_array_preserves_non_prefixed_exact_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gitleaks.json").write_text(json.dumps([
                {"Secret": "azure-openai-live-secret", "RuleID": "generic-api-key"},
            ]))
            found = harvest.parse_scanner_credentials(root)
            self.assertEqual(list(found), ["azure-openai-live-secret"])

    def test_verify_never_puts_credential_in_argv(self):
        completed = mock.Mock(returncode=0, stdout='{"valid":true,"billable":true}', stderr="")
        with mock.patch("subprocess.run", return_value=completed) as run:
            result = harvest.verify_credential("sk-proj-secret-value")
        self.assertTrue(result["billable"])
        self.assertNotIn("sk-proj-secret-value", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["input"], "sk-proj-secret-value")

    def test_verify_malformed_output_fails_closed(self):
        with mock.patch("sw_harvest_secrets.run_bounded", return_value={"exit_code": 1, "stdout": "not-json", "stderr": ""}):
            result = harvest.verify_credential("anything")
        self.assertFalse(result["valid"])
        self.assertFalse(result["billable"])


if __name__ == "__main__":
    unittest.main()
