#!/usr/bin/env python3
"""One-shot public web asset and credential harvester for stateless runners.

Downloads a page's JavaScript and available source maps into one temporary work
area, runs jsluice/gitleaks/trufflehog, extracts known credential formats, and
optionally triages them with sw-verify-cred. The JSON stdout is deliberately
bounded; full scanner output remains under --out for the lifetime of the job.
"""

import argparse
import hashlib
import html.parser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request

MAX_REPORT_CANDIDATES = 60
MAX_SCAN_FILES = 350
MAX_TEXT_BYTES = 2 * 1024 * 1024

CREDENTIAL_RE = re.compile(
    r"(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-svcacct-[A-Za-z0-9_-]{20,}|"
    r"sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{20,}|"
    r"gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9_-]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|r8_[A-Za-z0-9]{20,}|fw_[A-Za-z0-9_-]{20,}|"
    r"csk-[A-Za-z0-9_-]{20,}|tgp_v1_[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|"
    r"ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{16,}|"
    r"sk-[A-Za-z0-9]{32,})"
)
AI_PREFIXES = (
    "sk-proj-", "sk-svcacct-", "sk-ant-", "sk-or-v1-", "sk-", "gsk_",
    "xai-", "pplx-", "hf_", "r8_", "fw_", "csk-", "tgp_v1_", "AIza",
)
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".zip", ".gz"}


class AssetHTMLParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []
        self.inline = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            if attrs.get("src"):
                self.urls.append(attrs["src"])
        elif tag == "link" and attrs.get("href"):
            rel = set(str(attrs.get("rel", "")).lower().split())
            if rel.intersection({"modulepreload", "preload"}) and (
                attrs.get("as") == "script" or str(attrs["href"]).lower().split("?")[0].endswith((".js", ".mjs"))
            ):
                self.urls.append(attrs["href"])

    def handle_data(self, data):
        # The parser also sees non-script text; the small inline handler below is
        # intentionally conservative and only stores snippets with useful markers.
        if any(marker in data for marker in ("sourceMappingURL", "apiKey", "api_key", "AIza", "sk-proj-", "sk-ant-")):
            self.inline.append(data[:MAX_TEXT_BYTES])


def safe_name(url, suffix=".js"):
    parsed = urllib.parse.urlsplit(url)
    base = os.path.basename(parsed.path) or "asset"
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", base)[:80]
    if not base.endswith(suffix):
        base += suffix
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    return f"{digest}-{base}"


def run_bounded(argv, timeout, cwd=None, input_text=None):
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            input=input_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout[-2_000_000:],
            "stderr": proc.stderr[-4000:],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "stdout": "", "stderr": str(exc)[:1000]}


def curl_download(url, dest, timeout, max_bytes):
    dest.parent.mkdir(parents=True, exist_ok=True)
    result = run_bounded([
        "curl", "-fsSL", "--proto", "=http,https", "--max-time", str(timeout),
        "--max-filesize", str(max_bytes), "-o", str(dest), "--", url,
    ], timeout + 5)
    return result["exit_code"] == 0 and dest.is_file(), result["stderr"]


def source_map_urls(js_url, text):
    matches = re.findall(r"sourceMappingURL=([^\s*]+)", text[-8192:])
    if matches:
        return [urllib.parse.urljoin(js_url, matches[-1].strip("'\""))]
    return [js_url + ".map"]


def iter_scan_files(root):
    count = 0
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            path = Path(base) / name
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            try:
                if path.stat().st_size > 16 * 1024 * 1024:
                    continue
            except OSError:
                continue
            yield path
            count += 1
            if count >= MAX_SCAN_FILES:
                return


def extract_credentials(root):
    """Return {credential: first relative source} using known high-signal formats."""
    found = {}
    for path in iter_scan_files(root):
        try:
            if path.stat().st_size > MAX_TEXT_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in CREDENTIAL_RE.finditer(text):
            found.setdefault(match.group(0), str(path.relative_to(root)))
    return found


def parse_scanner_credentials(root):
    """Extract exact Secret/Raw values from gitleaks/trufflehog JSON or JSONL."""
    found = {}

    def walk(item, source):
        if isinstance(item, list):
            for value in item:
                walk(value, source)
            return
        if not isinstance(item, dict):
            return
        for key in ("Secret", "Raw"):
            value = item.get(key)
            if isinstance(value, str):
                value = value.strip()
                if 8 <= len(value) <= 4096:
                    found.setdefault(value, source)
        for key in ("match", "value"):
            value = item.get(key)
            if isinstance(value, str):
                for credential in CREDENTIAL_RE.findall(value):
                    found.setdefault(credential, source)
        for value in item.values():
            if isinstance(value, (dict, list)):
                walk(value, source)

    for path in iter_scan_files(root):
        if path.suffix.lower() not in {".json", ".jsonl", ".log"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:MAX_TEXT_BYTES]
        except OSError:
            continue
        source = str(path.relative_to(root))
        try:
            walk(json.loads(text), source)
            continue
        except (ValueError, TypeError):
            pass
        for line in text.splitlines():
            try:
                walk(json.loads(line), source)
            except (ValueError, TypeError):
                continue
    return found


def verify_credentials_batch(items, timeout=90):
    """Submit candidate credentials in a single batch to SW_VERIFY_URL/v1/verify/batch so
    cred-verifier centrally enforces dedup, jitter, sticky exit routing, and 401 circuit breaking."""
    verify_url = os.environ.get("SW_VERIFY_URL", "").strip()
    if not verify_url or not items:
        return None
    url = verify_url.rstrip("/") + "/v1/verify/batch"
    body = json.dumps({"items": items}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=max(timeout, 30)) as resp:
            parsed = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
                return parsed["results"]
    except Exception:
        return None
    return None


def verify_credential(credential, timeout=50):
    result = run_bounded(["sw-verify-cred", "--provider", "auto"], timeout, input_text=credential)
    try:
        parsed = json.loads(result["stdout"].strip())
        if isinstance(parsed, dict):
            return parsed
    except (ValueError, TypeError):
        pass
    return {"valid": False, "billable": False, "detail": "verification unavailable or non-JSON output"}


def harvest(args):
    out = Path(args.out).resolve()
    js_dir = out / "js"
    map_dir = out / "maps"
    src_dir = out / "sources"
    report_dir = out / "reports"
    for directory in (js_dir, map_dir, src_dir, report_dir):
        directory.mkdir(parents=True, exist_ok=True)

    summary = {
        "ok": True,
        "target": args.url,
        "output_dir": str(out),
        "js_downloaded": 0,
        "sourcemaps_downloaded": 0,
        "candidates": [],
        "errors": [],
    }
    deadline = time.monotonic() + args.timeout

    def budget(cap):
        return max(1, min(cap, int(deadline - time.monotonic())))
    root_path = out / "root.html"
    ok, error = curl_download(args.url, root_path, budget(45), 4 * 1024 * 1024)
    if not ok:
        summary["ok"] = False
        summary["errors"].append("root fetch failed: " + error[:300])
        return summary

    parser = AssetHTMLParser()
    parser.feed(root_path.read_text(encoding="utf-8", errors="ignore"))
    script_urls = []
    for raw in parser.urls:
        url = urllib.parse.urljoin(args.url, raw)
        if urllib.parse.urlsplit(url).scheme in {"http", "https"} and url not in script_urls:
            script_urls.append(url)
        if len(script_urls) >= args.max_js:
            break
    for index, snippet in enumerate(parser.inline[:10]):
        (js_dir / f"inline-{index:02d}.js").write_text(snippet, encoding="utf-8")

    downloaded = []
    for url in script_urls:
        if time.monotonic() >= deadline:
            summary["errors"].append("harvest deadline reached during JS downloads")
            break
        dest = js_dir / safe_name(url)
        ok, error = curl_download(url, dest, budget(45), 12 * 1024 * 1024)
        if ok:
            downloaded.append((url, dest))
        else:
            summary["errors"].append(f"JS fetch failed {url[:180]}: {error[:160]}")
    summary["js_downloaded"] = len(downloaded)

    map_count = 0
    for js_url, js_path in downloaded:
        if map_count >= args.max_maps or time.monotonic() >= deadline:
            break
        try:
            text = js_path.read_text(encoding="utf-8", errors="ignore")[-8192:]
        except OSError:
            continue
        for map_url in source_map_urls(js_url, text):
            map_path = map_dir / safe_name(map_url, ".map")
            ok, _ = curl_download(map_url, map_path, budget(45), 20 * 1024 * 1024)
            if not ok:
                continue
            map_count += 1
            source_out = src_dir / hashlib.sha256(map_url.encode("utf-8")).hexdigest()[:16]
            result = run_bounded(["sourcemapper", "-output", str(source_out), "-url", map_url], budget(90))
            if result["exit_code"] != 0:
                summary["errors"].append("sourcemapper failed: " + result["stderr"][:160])
            break
    summary["sourcemaps_downloaded"] = map_count

    scanners = [
        ("gitleaks", ["gitleaks", "detect", "--no-git", "--source", str(out), "--report-format", "json", "--report-path", str(report_dir / "gitleaks.json"), "--exit-code", "0"]),
        ("trufflehog", ["trufflehog", "filesystem", str(out), "--json", "--no-verification"]),
    ]
    for name, argv in scanners:
        result = run_bounded(argv, budget(240))
        (report_dir / f"{name}.log").write_text(result["stdout"], encoding="utf-8")
        if result["exit_code"] not in (0, 1):
            summary["errors"].append(f"{name} failed: {result['stderr'][:160]}")

    # jsluice accepts individual JavaScript files rather than a directory.
    jsluice_output = []
    for js_path in sorted(js_dir.glob("*.js"))[:args.max_js]:
        result = run_bounded(["jsluice", "secrets", str(js_path)], budget(45))
        jsluice_output.append(result["stdout"])
        if result["exit_code"] not in (0, 1):
            summary["errors"].append(f"jsluice failed for {js_path.name}: {result['stderr'][:160]}")
    (report_dir / "jsluice.jsonl").write_text("\n".join(jsluice_output), encoding="utf-8")

    candidates = extract_credentials(out)
    candidates.update({key: value for key, value in parse_scanner_credentials(report_dir).items() if key not in candidates})
    cand_slice = list(candidates.items())[:MAX_REPORT_CANDIDATES]

    verify_url = os.environ.get("SW_VERIFY_URL", "").strip()
    verify_indices = []
    batch_items = []
    if args.verify:
        for idx, (credential, source) in enumerate(cand_slice):
            if credential.startswith(AI_PREFIXES) and len(verify_indices) < args.verify_limit:
                verify_indices.append(idx)
                batch_items.append({
                    "provider": "auto",
                    "credential": credential[:4096],
                    "source_url": f"{args.url}#{source[:200]}",
                })

    batch_results = None
    if verify_url and batch_items and time.monotonic() < deadline:
        batch_results = verify_credentials_batch(batch_items, timeout=budget(120))

    verify_map = {}
    verify_count = 0
    if batch_results is not None and len(batch_results) == len(verify_indices):
        for idx, res in zip(verify_indices, batch_results):
            verify_map[idx] = res
        verify_count = len(batch_results)
    elif args.verify:
        for idx in verify_indices:
            if time.monotonic() >= deadline:
                break
            credential, _ = cand_slice[idx]
            verify_map[idx] = verify_credential(credential, timeout=budget(50))
            verify_count += 1

    for idx, (credential, source) in enumerate(cand_slice):
        item = {"credential": credential[:4096], "source": source[:500]}
        if idx in verify_map:
            item["verification"] = verify_map[idx]
        summary["candidates"].append(item)
    summary["candidate_count"] = len(candidates)
    summary["verification_attempts"] = verify_count
    summary["errors"] = summary["errors"][:20]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Public HTTP(S) page to harvest")
    parser.add_argument("--out", default="/tmp/sw-harvest", help="Temporary artifact directory")
    parser.add_argument("--max-js", type=int, default=60, choices=range(1, 201), metavar="1..200")
    parser.add_argument("--max-maps", type=int, default=20, choices=range(0, 81), metavar="0..80")
    parser.add_argument("--timeout", type=int, default=300, choices=range(30, 901), metavar="30..900")
    parser.add_argument("--verify", action="store_true", help="Triage known AI keys with sw-verify-cred")
    parser.add_argument("--verify-limit", type=int, default=12, choices=range(1, 51), metavar="1..50")
    args = parser.parse_args()
    parsed = urllib.parse.urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("--url must be an absolute HTTP(S) URL")
    print(json.dumps(harvest(args), ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
