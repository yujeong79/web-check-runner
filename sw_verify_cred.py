#!/usr/bin/env python3
"""
sw-verify-cred: Minimal-token API credential liveness & billability triage CLI.

Supports major AI inference platforms (OpenAI, OpenRouter, Anthropic, Gemini,
Azure OpenAI, Groq, xAI, Perplexity, DeepSeek, Mistral, Together, Fireworks,
Cerebras, Cohere, HuggingFace, Replicate, Voyage, ElevenLabs, DashScope,
Moonshot, SiliconFlow, and generic OpenAI-compatible gateways via --endpoint)
plus GitHub & Slack.

Sends minimal 1-token completion/embedding probes (max_tokens=1) to distinguish
funded, callable keys (`billable: true`) from unfunded/zero-quota keys
(`valid: true, billable: false, quota_exhausted: true`) and revoked/restricted
public keys (`valid: false`). Prints deterministic JSON with masked key output.
"""

import argparse
import hashlib
import json
import math
import os
import random
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    from curl_cffi import requests as _cffi_requests
except ImportError:
    _cffi_requests = None

DEFAULT_MIN_BALANCE_USD = 10.0
CNY_PER_USD = 7.2

USER_AGENTS = (
    "python-httpx/0.27.2",
    "python-httpx/0.28.1",
    "python-requests/2.31.0",
    "python-requests/2.32.3",
    "Python/3.11 aiohttp/3.10.11",
    "Python/3.12 aiohttp/3.11.11",
    "axios/1.7.7",
    "axios/1.7.9",
    "undici",
    "Go-http-client/1.1",
    "Go-http-client/2.0",
    "curl/8.7.1",
    "curl/8.9.1",
    "curl/8.10.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
)


def random_user_agent() -> str:
    return random.choice(USER_AGENTS)


PROVIDERS = [
    "auto",
    "openai",
    "openrouter",
    "anthropic",
    "gemini",
    "azure-openai",
    "groq",
    "xai",
    "perplexity",
    "deepseek",
    "mistral",
    "together",
    "fireworks",
    "cerebras",
    "cohere",
    "huggingface",
    "replicate",
    "voyage",
    "elevenlabs",
    "dashscope",
    "moonshot",
    "siliconflow",
    "openai-compat",
    "github",
    "slack",
    "aws",
    "aws-bedrock",
    "vertex-ai",
    "azure-entra",
    "stripe",
]

# OpenAI-compatible inference platforms: provider -> (base_url, default_model, model_prefixes)
OPENAI_COMPAT_PLATFORMS = {
    "openai": ("https://api.openai.com/v1", "gpt-4o-mini", ("gpt-4o", "gpt-4.1", "gpt-4", "gpt-3.5", "o4-", "o3-", "o1-")),
    "groq": ("https://api.groq.com/openai/v1", "llama-3.1-8b-instant", ("llama", "gemma", "mixtral", "qwen", "deepseek")),
    "xai": ("https://api.x.ai/v1", "grok-3-mini", ("grok",)),
    "perplexity": ("https://api.perplexity.ai", "sonar", ("sonar",)),
    "deepseek": ("https://api.deepseek.com/v1", "deepseek-chat", ("deepseek",)),
    "mistral": ("https://api.mistral.ai/v1", "mistral-small-latest", ("mistral", "ministral", "open-mistral", "pixtral")),
    "together": ("https://api.together.xyz/v1", "meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo", ("meta-llama", "Qwen", "mistral", "deepseek")),
    "fireworks": ("https://api.fireworks.ai/inference/v1", "accounts/fireworks/models/llama-v3p1-8b-instruct", ("accounts/fireworks/models/",)),
    "cerebras": ("https://api.cerebras.ai/v1", "llama3.1-8b", ("llama", "qwen")),
    "dashscope": ("https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-turbo", ("qwen",)),
    "moonshot": ("https://api.moonshot.cn/v1", "moonshot-v1-8k", ("moonshot", "kimi")),
    "siliconflow": ("https://api.siliconflow.cn/v1", "Qwen/Qwen2.5-7B-Instruct", ("Qwen/", "deepseek", "THUDM/", "meta-llama/")),
}


def mask_key(key: str) -> str:
    k = key.strip()
    if len(k) <= 10:
        return "***"
    return f"{k[:6]}...{k[-4:]}"


def detect_provider(key: str) -> str:
    k = key.strip()
    if k.startswith(("sk-or-v1-", "sk-or-")):
        return "openrouter"
    if k.startswith("sk-ant-"):
        return "anthropic"
    if k.startswith(("sk_live_", "rk_live_")):
        return "stripe"
    if k.startswith("ABSK"):
        return "aws-bedrock"
    if len(k) == 20 and k.startswith(("AKIA", "ASIA")) and k.isalnum() and k.isupper():
        return "aws"
    if k.startswith("{") and '"service_account"' in k:
        return "vertex-ai"
    if k.startswith("ya29."):
        return "vertex-ai"
    if k.startswith("gsk_"):
        return "groq"
    if k.startswith("xai-"):
        return "xai"
    if k.startswith("pplx-"):
        return "perplexity"
    if k.startswith("fw_"):
        return "fireworks"
    if k.startswith("csk-"):
        return "cerebras"
    if k.startswith("tgp_v1_"):
        return "together"
    if k.startswith("hf_"):
        return "huggingface"
    if k.startswith("r8_"):
        return "replicate"
    if k.startswith("pa-"):
        return "voyage"
    if k.startswith(("sk-proj-", "sk-svcacct-", "sk-")):
        return "openai"
    if k.startswith("AIza"):
        return "gemini"
    if k.startswith(("ghp_", "gho_", "ghu_", "ghs_", "github_pat_")):
        return "github"
    if k.startswith(("xoxb-", "xoxp-", "xoxa-", "xoxr-")):
        return "slack"
    return "unknown"


def http_json(url: str, headers: dict, method: str = "GET", payload: dict | None = None, timeout: int = 15):
    req_headers = dict(headers)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    if _cffi_requests is not None:
        try:
            resp = _cffi_requests.request(
                method=method,
                url=url,
                headers=req_headers or None,
                data=body,
                timeout=timeout,
                impersonate="chrome",
                allow_redirects=True,
            )
            raw = (resp.content or b"")[:65536].decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                data = json.loads(raw)
            except Exception:
                data = {"raw": raw[:300]}
            return int(resp.status_code), data, resp_headers
        except Exception as e:
            return 0, {"error": str(e)}, {}

    req_headers.setdefault("User-Agent", random_user_agent())
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(65536).decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                data = json.loads(raw)
            except Exception:
                data = {"raw": raw[:300]}
            return resp.status, data, resp_headers
    except urllib.error.HTTPError as e:
        raw = e.read(65536).decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw[:300]}
        return e.code, data, resp_headers
    except Exception as e:
        return 0, {"error": str(e)}, {}


def _err_text(data) -> str:
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("type") or str(err)
            return str(msg)[:240]
        if err:
            return str(err)[:240]
        if data.get("message"):
            return str(data["message"])[:240]
        if data.get("detail"):
            return str(data["detail"])[:240]
    return str(data)[:240]


def _is_quota_error(code: int, text: str) -> bool:
    low = text.lower()
    if code == 402:
        return True
    if code == 429 and any(k in low for k in ("quota", "billing", "credit", "balance", "exhausted", "limit", "rate")):
        return True
    if code == 400 and any(k in low for k in ("credit balance", "insufficient", "billing", "arrears", "overdue")):
        return True
    return False


def _to_float(val) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        if isinstance(val, str):
            val = val.strip().replace(",", "")
            if not val:
                return None
        f = float(val)
        if math.isnan(f) or math.isinf(f):
            return None
        return f
    except Exception:
        return None


def _apply_balance_gate(
    provider: str,
    balance_usd: float,
    balance_detail: str,
    min_balance_usd: float,
    res: dict,
    status_code: int = 200,
) -> bool:
    """Record queried balance and short-circuit with billable=False if below threshold or <= 0."""
    rounded = round(float(balance_usd), 4)
    res["balance_usd"] = rounded
    res["balance_detail"] = balance_detail
    if balance_usd < min_balance_usd or balance_usd <= 0:
        res["valid"] = True
        res["billable"] = False
        res["low_balance"] = True
        if balance_usd <= 0:
            res["quota_exhausted"] = True
        res["status_code"] = status_code
        suffix = f" ({balance_detail})" if balance_detail else ""
        if balance_usd <= 0:
            res["detail"] = (
                f"valid {provider} key but balance ${rounded:.4f} USD is zero/negative{suffix}; skipped 1-token probe"
            )
        else:
            res["detail"] = (
                f"valid {provider} key but balance ${rounded:.4f} USD is below ${min_balance_usd:.2f} threshold{suffix}; skipped 1-token probe"
            )
        return True
    return False


def _probe_openai_compat(
    provider: str,
    base_url: str,
    default_model: str,
    model_prefixes: tuple,
    key: str,
    model: str,
    timeout: int,
    ua: dict,
    res: dict,
    meta_note: str = "",
):
    base = base_url.rstrip("/")
    headers = {**ua, "Authorization": f"Bearer {key}"}
    probe_model = model or default_model

    if not probe_model:
        mcode, mdata, _ = http_json(f"{base}/models", headers, timeout=timeout)
        if mcode == 200 and isinstance(mdata, dict) and isinstance(mdata.get("data"), list) and mdata["data"]:
            probe_model = str(mdata["data"][0].get("id", ""))
        else:
            res["status_code"] = mcode
            res["detail"] = f"unable to discover model on {base}/models ({mcode}): {_err_text(mdata)}"
            return

    payload = {"model": probe_model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1}
    code, data, _ = http_json(f"{base}/chat/completions", headers, method="POST", payload=payload, timeout=timeout)

    # If default model is unavailable on this account, discover one from /models and retry once.
    if code in (400, 404) and not model:
        mcode, mdata, _ = http_json(f"{base}/models", headers, timeout=timeout)
        if mcode == 200 and isinstance(mdata, dict) and isinstance(mdata.get("data"), list):
            chosen = ""
            for item in mdata["data"]:
                mid = str(item.get("id", ""))
                if mid and (not model_prefixes or any(mid.lower().startswith(p.lower()) for p in model_prefixes)):
                    chosen = mid
                    break
            if not chosen and mdata["data"]:
                chosen = str(mdata["data"][0].get("id", ""))
            if chosen and chosen != probe_model:
                probe_model = chosen
                payload["model"] = probe_model
                code, data, _ = http_json(f"{base}/chat/completions", headers, method="POST", payload=payload, timeout=timeout)

    res["status_code"] = code
    res["probe_model"] = probe_model
    suffix = f"; {meta_note}" if meta_note else ""
    if code == 200 and isinstance(data, dict) and data.get("choices"):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active funded {provider} key (1-token probe OK on {probe_model}{suffix})"
        return
    err = _err_text(data)
    if _is_quota_error(code, err) or code == 429:
        res["valid"] = True
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid {provider} key but unfunded/rate-limited ({code}{suffix}): {err}"
    else:
        res["detail"] = f"rejected/inactive ({code}{suffix}): {err}"


def _probe_deepseek(key: str, model: str, timeout: int, ua: dict, res: dict, min_balance_usd: float = DEFAULT_MIN_BALANCE_USD):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    bcode, bdata, _ = http_json("https://api.deepseek.com/user/balance", headers, timeout=timeout)
    meta = ""
    if bcode == 200 and isinstance(bdata, dict):
        infos = bdata.get("balance_infos") or []
        summary = ", ".join(f"{i.get('currency')}={i.get('total_balance')}" for i in infos if isinstance(i, dict))
        meta = f"available={bdata.get('is_available')}, balance=[{summary}]"
        total_usd = 0.0
        parsed_any = False
        for item in infos:
            if not isinstance(item, dict):
                continue
            curr = str(item.get("currency", "")).strip().upper()
            val = _to_float(item.get("total_balance"))
            if val is None:
                continue
            if curr == "USD":
                total_usd += val
                parsed_any = True
            elif curr in ("CNY", "RMB"):
                total_usd += val / CNY_PER_USD
                parsed_any = True
        if bdata.get("is_available") is False:
            bal = total_usd if parsed_any else 0.0
            if bal > 0:
                bal = 0.0
            if _apply_balance_gate("deepseek", bal, meta, min_balance_usd, res, status_code=bcode):
                return
        elif parsed_any:
            if _apply_balance_gate("deepseek", total_usd, meta, min_balance_usd, res, status_code=bcode):
                return
    elif bcode in (401, 403):
        res["status_code"] = bcode
        res["detail"] = f"rejected/inactive ({bcode}): {_err_text(bdata)}"
        return
    base_url, default_model, prefixes = OPENAI_COMPAT_PLATFORMS["deepseek"]
    _probe_openai_compat("deepseek", base_url, default_model, prefixes, key, model, timeout, ua, res, meta_note=meta)


def _probe_openrouter(key: str, model: str, timeout: int, ua: dict, res: dict, min_balance_usd: float = DEFAULT_MIN_BALANCE_USD):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    kcode, kdata, _ = http_json("https://openrouter.ai/api/v1/auth/key", headers, timeout=timeout)
    meta_parts = []
    limit_remaining = None
    account_remaining = None
    is_free_tier = None
    if kcode == 200 and isinstance(kdata, dict) and isinstance(kdata.get("data"), dict):
        d = kdata["data"]
        limit = _to_float(d.get("limit"))
        usage = _to_float(d.get("usage"))
        limit_remaining = _to_float(d.get("limit_remaining"))
        if limit_remaining is None and limit is not None and usage is not None:
            limit_remaining = limit - usage
        is_free_tier = d.get("is_free_tier")
        meta_parts.append(
            f"label={d.get('label', '')}, limit={d.get('limit')}, limit_remaining={limit_remaining}, usage={d.get('usage')}, free_tier={is_free_tier}"
        )

        ccode, cdata, _ = http_json("https://openrouter.ai/api/v1/credits", headers, timeout=timeout)
        if ccode == 200 and isinstance(cdata, dict) and isinstance(cdata.get("data"), dict):
            cd = cdata["data"]
            total_credits = _to_float(cd.get("total_credits"))
            total_usage = _to_float(cd.get("total_usage"))
            if total_credits is not None and total_usage is not None:
                account_remaining = total_credits - total_usage
                meta_parts.append(f"credits_remaining={round(account_remaining, 4)}")

        meta_note = "; ".join(meta_parts)
        candidates = [v for v in (limit_remaining, account_remaining) if v is not None]
        if candidates:
            effective_usd = min(candidates)
            if _apply_balance_gate("openrouter", effective_usd, meta_note, min_balance_usd, res, status_code=kcode):
                return
        elif is_free_tier is True:
            if _apply_balance_gate("openrouter", 0.0, meta_note, min_balance_usd, res, status_code=kcode):
                return
    elif kcode in (401, 403):
        res["status_code"] = kcode
        res["detail"] = f"rejected/inactive ({kcode}): {_err_text(kdata)}"
        return

    meta_note = "; ".join(meta_parts)
    _probe_openai_compat(
        "openrouter",
        "https://openrouter.ai/api/v1",
        "openai/gpt-4o-mini",
        ("openai/", "deepseek/", "meta-llama/"),
        key,
        model,
        timeout,
        ua,
        res,
        meta_note=meta_note,
    )
    if kcode == 200 and not res["valid"]:
        res["valid"] = True
        res["quota_exhausted"] = True


def _probe_moonshot(key: str, model: str, timeout: int, ua: dict, res: dict, min_balance_usd: float = DEFAULT_MIN_BALANCE_USD):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    bcode, bdata, _ = http_json("https://api.moonshot.cn/v1/users/me/balance", headers, timeout=timeout)
    meta = ""
    if bcode == 200 and isinstance(bdata, dict):
        d = bdata.get("data") if isinstance(bdata.get("data"), dict) else bdata
        avail_cny = _to_float(d.get("available_balance"))
        if avail_cny is not None:
            usd = avail_cny / CNY_PER_USD
            meta = f"available_balance={avail_cny} CNY (~${usd:.4f} USD)"
            if _apply_balance_gate("moonshot", usd, meta, min_balance_usd, res, status_code=bcode):
                return
    elif bcode in (401, 403):
        res["status_code"] = bcode
        res["detail"] = f"rejected/inactive ({bcode}): {_err_text(bdata)}"
        return
    base_url, default_model, prefixes = OPENAI_COMPAT_PLATFORMS["moonshot"]
    _probe_openai_compat("moonshot", base_url, default_model, prefixes, key, model, timeout, ua, res, meta_note=meta)


def _probe_siliconflow(key: str, model: str, timeout: int, ua: dict, res: dict, min_balance_usd: float = DEFAULT_MIN_BALANCE_USD):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    bcode, bdata, _ = http_json("https://api.siliconflow.cn/v1/user/info", headers, timeout=timeout)
    meta = ""
    if bcode == 200 and isinstance(bdata, dict):
        d = bdata.get("data") if isinstance(bdata.get("data"), dict) else bdata
        total_cny = _to_float(d.get("totalBalance"))
        if total_cny is None:
            total_cny = _to_float(d.get("balance"))
        if total_cny is not None:
            usd = total_cny / CNY_PER_USD
            meta = f"totalBalance={total_cny} CNY (~${usd:.4f} USD)"
            if _apply_balance_gate("siliconflow", usd, meta, min_balance_usd, res, status_code=bcode):
                return
    elif bcode in (401, 403):
        res["status_code"] = bcode
        res["detail"] = f"rejected/inactive ({bcode}): {_err_text(bdata)}"
        return
    base_url, default_model, prefixes = OPENAI_COMPAT_PLATFORMS["siliconflow"]
    _probe_openai_compat("siliconflow", base_url, default_model, prefixes, key, model, timeout, ua, res, meta_note=meta)


def _probe_openai_compat_with_balance(
    endpoint: str,
    key: str,
    model: str,
    timeout: int,
    ua: dict,
    res: dict,
    min_balance_usd: float = DEFAULT_MIN_BALANCE_USD,
):
    base = endpoint.strip().rstrip("/")
    billing_base = base if base.endswith("/v1") else f"{base}/v1"
    headers = {**ua, "Authorization": f"Bearer {key}"}
    meta = ""
    scode, sdata, _ = http_json(f"{billing_base}/dashboard/billing/subscription", headers, timeout=timeout)
    if scode == 200 and isinstance(sdata, dict):
        hard_limit = _to_float(sdata.get("hard_limit_usd"))
        if hard_limit is None:
            hard_limit = _to_float(sdata.get("system_hard_limit_usd"))
        if hard_limit is not None:
            used_usd = 0.0
            ucode, udata, _ = http_json(
                f"{billing_base}/dashboard/billing/usage?start_date=2020-01-01&end_date=2099-12-31",
                headers,
                timeout=timeout,
            )
            if ucode == 200 and isinstance(udata, dict):
                total_usage_cents = _to_float(udata.get("total_usage"))
                if total_usage_cents is not None:
                    used_usd = total_usage_cents / 100.0
            remaining_usd = hard_limit - used_usd
            meta = f"hard_limit_usd={hard_limit}, used_usd={used_usd:.4f}, remaining_usd={remaining_usd:.4f}"
            if _apply_balance_gate("openai-compat", remaining_usd, meta, min_balance_usd, res, status_code=scode):
                return
    _probe_openai_compat("openai-compat", base, model, (), key, model, timeout, ua, res, meta_note=meta)


def _probe_anthropic(key: str, model: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "x-api-key": key, "anthropic-version": "2023-06-01"}
    probe_model = model or "claude-3-5-haiku-latest"
    payload = {"model": probe_model, "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]}
    code, data, _ = http_json("https://api.anthropic.com/v1/messages", headers, method="POST", payload=payload, timeout=timeout)

    if code == 404 and not model:
        mcode, mdata, _ = http_json("https://api.anthropic.com/v1/models", headers, timeout=timeout)
        if mcode == 200 and isinstance(mdata, dict) and isinstance(mdata.get("data"), list) and mdata["data"]:
            probe_model = str(mdata["data"][0].get("id", probe_model))
            payload["model"] = probe_model
            code, data, _ = http_json("https://api.anthropic.com/v1/messages", headers, method="POST", payload=payload, timeout=timeout)

    res["status_code"] = code
    res["probe_model"] = probe_model
    if code == 200 and isinstance(data, dict) and (data.get("content") or data.get("id")):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active funded Anthropic key (1-token probe OK on {probe_model})"
        return
    err = _err_text(data)
    if _is_quota_error(code, err) or code == 429:
        res["valid"] = True
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid Anthropic key but unfunded/rate-limited ({code}): {err}"
    else:
        res["detail"] = f"rejected/inactive ({code}): {err}"


def _probe_gemini(key: str, model: str, timeout: int, ua: dict, res: dict):
    qs = urllib.parse.urlencode({"key": key})
    probe_model = model or "gemini-2.0-flash"
    payload = {"contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {"maxOutputTokens": 1}}
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{probe_model}:generateContent?{qs}"
    code, data, _ = http_json(url, ua, method="POST", payload=payload, timeout=timeout)

    if code == 404 and not model:
        mcode, mdata, _ = http_json(f"https://generativelanguage.googleapis.com/v1beta/models?{qs}", ua, timeout=timeout)
        if mcode == 200 and isinstance(mdata, dict) and isinstance(mdata.get("models"), list):
            for item in mdata["models"]:
                methods = item.get("supportedGenerationMethods") or []
                name = str(item.get("name", ""))
                if "generateContent" in methods and "gemini" in name.lower():
                    probe_model = name.removeprefix("models/")
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{probe_model}:generateContent?{qs}"
                    code, data, _ = http_json(url, ua, method="POST", payload=payload, timeout=timeout)
                    break

    res["status_code"] = code
    res["probe_model"] = probe_model
    if code == 200 and isinstance(data, dict) and data.get("candidates"):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active callable Gemini API key (1-token generateContent OK on {probe_model})"
        return
    err = _err_text(data)
    if _is_quota_error(code, err) or code == 429:
        res["valid"] = True
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid Gemini key but quota exhausted ({code}): {err}"
    else:
        res["detail"] = f"not a callable Gemini key (restricted Firebase/Maps or revoked, {code}): {err}"


def _probe_azure_openai(key: str, endpoint: str, model: str, timeout: int, ua: dict, res: dict):
    ep = endpoint.strip().rstrip("/")
    if not ep:
        res["detail"] = "missing --endpoint for azure-openai"
        return
    headers = {**ua, "api-key": key}
    deployment = model.strip()
    if deployment:
        url = f"{ep}/openai/deployments/{urllib.parse.quote(deployment, safe='')}/chat/completions?api-version=2024-06-01"
        payload = {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 1}
        code, data, _ = http_json(url, headers, method="POST", payload=payload, timeout=timeout)
        res["status_code"] = code
        res["probe_model"] = deployment
        if code == 200 and isinstance(data, dict) and data.get("choices"):
            res["valid"] = True
            res["billable"] = True
            res["detail"] = f"active callable Azure OpenAI key (1-token probe OK on deployment {deployment})"
            return
        err = _err_text(data)
        if _is_quota_error(code, err) or code == 429:
            res["valid"] = True
            res["billable"] = False
            res["quota_exhausted"] = True
            res["detail"] = f"valid Azure OpenAI key but rate-limited/quota ({code}): {err}"
            return
        res["detail"] = f"rejected/inactive ({code}): {err}"
        return

    code, data, _ = http_json(f"{ep}/openai/models?api-version=2024-06-01", headers, timeout=timeout)
    res["status_code"] = code
    if code == 200 and isinstance(data, dict) and isinstance(data.get("data"), list):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active Azure OpenAI key ({len(data['data'])} models; pass --model <deployment> for 1-token probe)"
    else:
        res["detail"] = f"rejected/inactive ({code}): {_err_text(data)}"


def _probe_cohere(key: str, model: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    probe_model = model or "command-r7b-12-2024"
    payload = {"model": probe_model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1}
    code, data, _ = http_json("https://api.cohere.com/v2/chat", headers, method="POST", payload=payload, timeout=timeout)
    if code == 404 and not model:
        mcode, mdata, _ = http_json("https://api.cohere.com/v1/models?endpoint=chat", headers, timeout=timeout)
        if mcode == 200 and isinstance(mdata, dict) and isinstance(mdata.get("models"), list) and mdata["models"]:
            probe_model = str(mdata["models"][0].get("name", probe_model))
            payload["model"] = probe_model
            code, data, _ = http_json("https://api.cohere.com/v2/chat", headers, method="POST", payload=payload, timeout=timeout)
    res["status_code"] = code
    res["probe_model"] = probe_model
    if code == 200 and isinstance(data, dict) and (data.get("message") or data.get("id")):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active funded Cohere key (1-token probe OK on {probe_model})"
        return
    err = _err_text(data)
    if _is_quota_error(code, err) or code == 429:
        res["valid"] = True
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid Cohere key but quota/rate-limited ({code}): {err}"
    else:
        res["detail"] = f"rejected/inactive ({code}): {err}"


def _probe_huggingface(key: str, model: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    wcode, wdata, _ = http_json("https://huggingface.co/api/whoami-v2", headers, timeout=timeout)
    res["status_code"] = wcode
    if wcode != 200 or not isinstance(wdata, dict) or not wdata.get("name"):
        res["detail"] = f"rejected/inactive ({wcode}): {_err_text(wdata)}"
        return
    user = wdata.get("name", "")
    role = wdata.get("auth", {}).get("accessToken", {}).get("role", "") if isinstance(wdata.get("auth"), dict) else ""
    probe_model = model or "Qwen/Qwen2.5-7B-Instruct"
    payload = {"model": probe_model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1}
    icode, idata, _ = http_json("https://router.huggingface.co/v1/chat/completions", headers, method="POST", payload=payload, timeout=timeout)
    res["valid"] = True
    res["probe_model"] = probe_model
    if icode == 200 and isinstance(idata, dict) and idata.get("choices"):
        res["billable"] = True
        res["detail"] = f"active HuggingFace token (user={user}, role={role}, 1-token router inference OK on {probe_model})"
    elif _is_quota_error(icode, _err_text(idata)) or icode == 429:
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid HuggingFace token (user={user}, role={role}) but inference quota exceeded ({icode})"
    else:
        res["billable"] = True
        res["detail"] = f"active HuggingFace token (user={user}, role={role}; router inference status={icode})"


def _probe_replicate(key: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    code, data, _ = http_json("https://api.replicate.com/v1/account", headers, timeout=timeout)
    res["status_code"] = code
    if code == 200 and isinstance(data, dict) and data.get("username"):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active Replicate token (username={data.get('username')}, type={data.get('type')})"
    else:
        res["detail"] = f"rejected/inactive ({code}): {_err_text(data)}"


def _probe_voyage(key: str, model: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "Authorization": f"Bearer {key}"}
    probe_model = model or "voyage-3-lite"
    payload = {"input": ["hi"], "model": probe_model}
    code, data, _ = http_json("https://api.voyageai.com/v1/embeddings", headers, method="POST", payload=payload, timeout=timeout)
    res["status_code"] = code
    res["probe_model"] = probe_model
    if code == 200 and isinstance(data, dict) and data.get("data"):
        res["valid"] = True
        res["billable"] = True
        res["detail"] = f"active funded Voyage AI key (1-word embedding OK on {probe_model})"
        return
    err = _err_text(data)
    if _is_quota_error(code, err) or code == 429:
        res["valid"] = True
        res["billable"] = False
        res["quota_exhausted"] = True
        res["detail"] = f"valid Voyage AI key but quota/rate-limited ({code}): {err}"
    else:
        res["detail"] = f"rejected/inactive ({code}): {err}"


def _probe_elevenlabs(key: str, timeout: int, ua: dict, res: dict):
    headers = {**ua, "xi-api-key": key}
    code, data, _ = http_json("https://api.elevenlabs.io/v1/user/subscription", headers, timeout=timeout)
    res["status_code"] = code
    if code == 200 and isinstance(data, dict) and "tier" in data:
        used = data.get("character_count", 0)
        limit = data.get("character_limit", 0)
        res["valid"] = True
        res["billable"] = bool(limit and used < limit)
        res["quota_exhausted"] = bool(limit and used >= limit)
        res["detail"] = f"active ElevenLabs key (tier={data.get('tier')}, chars={used}/{limit})"
    else:
        res["detail"] = f"rejected/inactive ({code}): {_err_text(data)}"


def _call_remote_verifier(
    verify_url: str,
    path: str,
    payload: dict,
    timeout: int = 60,
) -> dict | None:
    """Call local loopback SW_VERIFY_URL -> Reverse-WS -> modal-hub -> cred-verifier (bypassing HTTP_PROXY)."""
    url = verify_url.rstrip("/") + path
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as e:
        raw = e.read(65536).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
        return {"valid": False, "billable": False, "status_code": e.code, "detail": f"cred-verifier HTTP {e.code}: {raw[:240]}"}
    except Exception as e:
        return {"valid": False, "billable": False, "status_code": 0, "detail": f"cred-verifier unreachable: {e}"}


def verify(
    provider: str,
    key: str,
    endpoint: str = "",
    model: str = "",
    timeout: int = 15,
    min_balance_usd: float = DEFAULT_MIN_BALANCE_USD,
    secret_key: str = "",
    session_token: str = "",
    workspace_id: str = "",
    region: str = "",
    mode: str = "triage",
    force_refresh: bool = False,
) -> dict:
    key = key.strip()
    verify_url = os.environ.get("SW_VERIFY_URL", "").strip()
    if verify_url:
        payload = {
            "provider": provider,
            "credential": key,
            "endpoint": endpoint,
            "model": model,
            "timeout_sec": timeout,
            "min_balance_usd": min_balance_usd,
            "mode": mode,
            "force_refresh": force_refresh,
        }
        if secret_key:
            payload["secret_key"] = secret_key
        if session_token:
            payload["session_token"] = session_token
        if workspace_id:
            payload["workspace_id"] = workspace_id
        if region:
            payload["region"] = region
        remote = _call_remote_verifier(verify_url, "/v1/verify", payload, timeout=max(timeout + 15, 60))
        if isinstance(remote, dict):
            return remote

    auto_detected = provider == "auto"
    if auto_detected:
        provider = detect_provider(key)

    res = {
        "valid": False,
        "billable": False,
        "quota_exhausted": False,
        "low_balance": False,
        "balance_usd": None,
        "balance_detail": "",
        "provider": provider,
        "probe_model": "",
        "status_code": 0,
        "masked_key": mask_key(key),
        "key_sha256_16": hashlib.sha256(key.encode("utf-8")).hexdigest()[:16],
        "detail": "",
    }

    ua = {"User-Agent": random_user_agent()}

    if provider == "openai":
        base_url, default_model, prefixes = OPENAI_COMPAT_PLATFORMS["openai"]
        _probe_openai_compat("openai", base_url, default_model, prefixes, key, model, timeout, ua, res)
        # Ambiguous plain `sk-...` keys may belong to DeepSeek; retry DeepSeek automatically if OpenAI returns 401.
        if auto_detected and not res["valid"] and res["status_code"] == 401 and key.startswith("sk-") and not key.startswith(("sk-proj-", "sk-svcacct-")):
            ds_res = dict(res, provider="deepseek", status_code=0, probe_model="", detail="")
            _probe_deepseek(key, model, timeout, ua, ds_res, min_balance_usd=min_balance_usd)
            if ds_res["valid"]:
                return ds_res
    elif provider == "deepseek":
        _probe_deepseek(key, model, timeout, ua, res, min_balance_usd=min_balance_usd)
    elif provider == "openrouter":
        _probe_openrouter(key, model, timeout, ua, res, min_balance_usd=min_balance_usd)
    elif provider == "moonshot":
        _probe_moonshot(key, model, timeout, ua, res, min_balance_usd=min_balance_usd)
    elif provider == "siliconflow":
        _probe_siliconflow(key, model, timeout, ua, res, min_balance_usd=min_balance_usd)
    elif provider == "anthropic":
        _probe_anthropic(key, model, timeout, ua, res)
    elif provider == "gemini":
        _probe_gemini(key, model, timeout, ua, res)
    elif provider == "azure-openai":
        _probe_azure_openai(key, endpoint, model, timeout, ua, res)
    elif provider == "cohere":
        _probe_cohere(key, model, timeout, ua, res)
    elif provider == "huggingface":
        _probe_huggingface(key, model, timeout, ua, res)
    elif provider == "replicate":
        _probe_replicate(key, timeout, ua, res)
    elif provider == "voyage":
        _probe_voyage(key, model, timeout, ua, res)
    elif provider == "elevenlabs":
        _probe_elevenlabs(key, timeout, ua, res)
    elif provider == "openai-compat":
        if not endpoint.strip():
            res["detail"] = "missing --endpoint for openai-compat"
        else:
            _probe_openai_compat_with_balance(
                endpoint.strip(), key, model, timeout, ua, res, min_balance_usd=min_balance_usd
            )
    elif provider in OPENAI_COMPAT_PLATFORMS:
        base_url, default_model, prefixes = OPENAI_COMPAT_PLATFORMS[provider]
        _probe_openai_compat(provider, base_url, default_model, prefixes, key, model, timeout, ua, res)
    elif provider == "github":
        code, data, headers = http_json(
            "https://api.github.com/user",
            {**ua, "Authorization": f"Bearer {key}", "Accept": "application/vnd.github+json"},
            timeout=timeout,
        )
        res["status_code"] = code
        if code == 200 and isinstance(data, dict) and data.get("login"):
            res["valid"] = True
            res["billable"] = True
            scopes = headers.get("x-oauth-scopes", "")
            res["detail"] = f"active GitHub token (login={data.get('login')}, scopes={scopes or 'fine-grained/none'})"
        else:
            res["detail"] = f"rejected/inactive ({code}): {_err_text(data)}"
    elif provider == "slack":
        code, data, _ = http_json(
            "https://slack.com/api/auth.test",
            {**ua, "Authorization": f"Bearer {key}"},
            method="POST",
            timeout=timeout,
        )
        res["status_code"] = code
        if code == 200 and isinstance(data, dict) and data.get("ok") is True:
            res["valid"] = True
            res["billable"] = True
            res["detail"] = f"active Slack token (team={data.get('team')}, user={data.get('user')})"
        else:
            res["detail"] = f"rejected/inactive ({code}): {_err_text(data)}"
    else:
        res["detail"] = f"unsupported or undetected provider '{provider}'; specify --provider explicitly"

    return res


def main() -> int:
    parser = argparse.ArgumentParser(description="Minimal-token AI inference & API credential triage CLI")
    parser.add_argument("--provider", default="auto", choices=PROVIDERS)
    parser.add_argument("--key", default="", help="Credential value (or use --key-env or stdin)")
    parser.add_argument("--key-env", default="", help="Environment variable holding credential value")
    parser.add_argument("--key-file", default="", help="Path to file holding credential value (e.g. GCP SA JSON)")
    parser.add_argument("--secret-key", default="", help="Paired secret key (e.g. AWS SecretAccessKey / Azure client_secret)")
    parser.add_argument("--session-token", default="", help="Optional session token (e.g. AWS SessionToken)")
    parser.add_argument("--workspace-id", default="", help="Optional workspace/project/tenant ID")
    parser.add_argument("--region", default="", help="Optional single cloud region (e.g. us-east-1, us-central1)")
    parser.add_argument("--endpoint", default="", help="Base URL (for azure-openai, azure-entra, and openai-compat)")
    parser.add_argument("--model", default="", help="Optional model or Azure deployment name for 1-token probe")
    parser.add_argument("--mode", default="triage", choices=["triage", "deep"], help="Probe mode (default: triage)")
    parser.add_argument("--fresh", action="store_true", help="Bypass cred-verifier cache and force fresh probe")
    parser.add_argument("--timeout", type=int, default=15, help="HTTP timeout in seconds")
    parser.add_argument(
        "--min-balance-usd",
        type=float,
        default=DEFAULT_MIN_BALANCE_USD,
        help="Minimum remaining USD balance required for billable=true (default: 10.0)",
    )
    args = parser.parse_args()

    key = args.key
    if not key and args.key_file:
        with open(args.key_file, "r", encoding="utf-8") as fh:
            key = fh.read().strip()
    if not key and args.key_env:
        key = os.environ.get(args.key_env, "")
    if not key and not sys.stdin.isatty():
        key = sys.stdin.read().strip()
    if not key:
        print(json.dumps({"valid": False, "billable": False, "error": "no key provided"}))
        return 2

    out = verify(
        args.provider,
        key,
        endpoint=args.endpoint,
        model=args.model,
        timeout=args.timeout,
        min_balance_usd=args.min_balance_usd,
        secret_key=args.secret_key,
        session_token=args.session_token,
        workspace_id=args.workspace_id,
        region=args.region,
        mode=args.mode,
        force_refresh=args.fresh,
    )
    print(json.dumps(out))
    return 0 if (out.get("valid") and out.get("billable")) else 1


if __name__ == "__main__":
    sys.exit(main())
