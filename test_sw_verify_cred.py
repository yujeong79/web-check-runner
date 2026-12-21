import unittest
from unittest.mock import patch

import sw_verify_cred as svc


class TestSwVerifyCredBalanceGate(unittest.TestCase):
    def test_deepseek_low_usd_balance_skips_probe_and_marks_unbillable(self):
        calls = []

        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            calls.append((method, url))
            if url.endswith("/user/balance"):
                return 200, {
                    "is_available": True,
                    "balance_infos": [{"currency": "USD", "total_balance": "9.99"}],
                }, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("deepseek", "sk-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertFalse(out["quota_exhausted"])
        self.assertEqual(out["balance_usd"], 9.99)
        self.assertEqual(len(calls), 1)

    def test_deepseek_negative_cny_balance_marks_unbillable_and_exhausted(self):
        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            if url.endswith("/user/balance"):
                return 200, {
                    "is_available": False,
                    "balance_infos": [{"currency": "CNY", "total_balance": "-14.4"}],
                }, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("deepseek", "sk-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertTrue(out["quota_exhausted"])
        self.assertEqual(out["balance_usd"], -2.0)

    def test_deepseek_sufficient_cny_balance_runs_1_token_probe(self):
        calls = []

        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            calls.append((method, url))
            if url.endswith("/user/balance"):
                return 200, {
                    "is_available": True,
                    "balance_infos": [{"currency": "CNY", "total_balance": "72.0"}],
                }, {}
            if url.endswith("/chat/completions"):
                return 200, {"choices": [{"message": {"content": "hi"}}]}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("deepseek", "sk-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertTrue(out["billable"])
        self.assertFalse(out["low_balance"])
        self.assertEqual(out["balance_usd"], 10.0)
        self.assertEqual(len(calls), 2)

    def test_openrouter_low_credits_remaining_marks_unbillable(self):
        calls = []

        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            calls.append((method, url))
            if url.endswith("/auth/key"):
                return 200, {"data": {"label": "prod", "limit": None, "usage": 12.5, "is_free_tier": False}}, {}
            if url.endswith("/credits"):
                return 200, {"data": {"total_credits": 20.0, "total_usage": 15.0}}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("openrouter", "sk-or-v1-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertEqual(out["balance_usd"], 5.0)
        self.assertEqual(len(calls), 2)

    def test_openrouter_key_limit_overrides_high_account_credits(self):
        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            if url.endswith("/auth/key"):
                return 200, {"data": {"label": "capped", "limit": 10.0, "limit_remaining": 3.5, "usage": 6.5, "is_free_tier": False}}, {}
            if url.endswith("/credits"):
                return 200, {"data": {"total_credits": 500.0, "total_usage": 10.0}}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("openrouter", "sk-or-v1-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertEqual(out["balance_usd"], 3.5)

    def test_openrouter_credits_403_falls_back_to_1_token_probe(self):
        calls = []

        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            calls.append((method, url))
            if url.endswith("/auth/key"):
                return 200, {"data": {"label": "prod", "limit": None, "usage": 1.0, "is_free_tier": False}}, {}
            if url.endswith("/credits"):
                return 403, {"error": "forbidden"}, {}
            if url.endswith("/chat/completions"):
                return 200, {"choices": [{"message": {"content": "ok"}}]}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("openrouter", "sk-or-v1-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertTrue(out["billable"])
        self.assertIsNone(out["balance_usd"])
        self.assertEqual(len(calls), 3)

    def test_moonshot_low_cny_balance_marks_unbillable(self):
        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            if url.endswith("/users/me/balance"):
                return 200, {"data": {"available_balance": 36.0}}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("moonshot", "sk-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertEqual(out["balance_usd"], 5.0)

    def test_siliconflow_low_cny_balance_marks_unbillable(self):
        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            if url.endswith("/user/info"):
                return 200, {"data": {"totalBalance": "50.4"}}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("siliconflow", "sk-1234567890abcdef")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertEqual(out["balance_usd"], 7.0)

    def test_openai_compat_oneapi_low_balance_marks_unbillable(self):
        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            if url.endswith("/v1/dashboard/billing/subscription"):
                return 200, {"hard_limit_usd": 20.0}, {}
            if "/v1/dashboard/billing/usage" in url:
                return 200, {"total_usage": 1500.0}, {}  # $15.00 used -> $5.00 remaining
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("openai-compat", "sk-custom1234567890", endpoint="https://relay.example.com/v1")

        self.assertTrue(out["valid"])
        self.assertFalse(out["billable"])
        self.assertTrue(out["low_balance"])
        self.assertEqual(out["balance_usd"], 5.0)

    def test_openai_compat_without_billing_endpoint_falls_back_to_probe(self):
        calls = []

        def fake_http(url, headers, method="GET", payload=None, timeout=15):
            calls.append((method, url))
            if url.endswith("/v1/dashboard/billing/subscription"):
                return 404, {"error": "not found"}, {}
            if url.endswith("/v1/models"):
                return 200, {"data": [{"id": "gpt-4o-mini"}]}, {}
            if url.endswith("/v1/chat/completions"):
                return 200, {"choices": [{"message": {"content": "ok"}}]}, {}
            raise AssertionError(f"unexpected call: {url}")

        with patch.object(svc, "http_json", side_effect=fake_http):
            out = svc.verify("openai-compat", "sk-custom1234567890", endpoint="https://relay.example.com/v1")

        self.assertTrue(out["valid"])
        self.assertTrue(out["billable"])
        self.assertIsNone(out["balance_usd"])
        self.assertEqual(len(calls), 3)

    def test_user_agent_is_randomized_and_non_ioc(self):
        seen_uas = set()
        for _ in range(30):
            call_uas = []

            def fake_http(url, headers, method="GET", payload=None, timeout=15):
                ua = headers.get("User-Agent", "")
                call_uas.append(ua)
                if url.endswith("/user/balance"):
                    return 200, {
                        "is_available": True,
                        "balance_infos": [{"currency": "USD", "total_balance": "20.0"}],
                    }, {}
                if url.endswith("/chat/completions"):
                    return 200, {"choices": [{"message": {"content": "ok"}}]}, {}
                raise AssertionError(f"unexpected call: {url}")

            with patch.object(svc, "http_json", side_effect=fake_http):
                out = svc.verify("deepseek", "sk-1234567890abcdef")

            self.assertTrue(out["valid"])
            self.assertEqual(len(call_uas), 2)
            self.assertEqual(call_uas[0], call_uas[1])
            self.assertIn(call_uas[0], svc.USER_AGENTS)
            self.assertNotIn("sw-verify-cred", call_uas[0].lower())
            seen_uas.add(call_uas[0])

        self.assertGreater(len(seen_uas), 1)


if __name__ == "__main__":
    unittest.main()
