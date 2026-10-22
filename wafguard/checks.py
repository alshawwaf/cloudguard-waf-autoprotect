"""Replay [[checks.cases]] against the protected site and compare status codes.

Every attempt runs all cases, and the result is only a pass when every case
matches in the same attempt: a new policy that blocks a previously allowed
request must show up as a failure, not hide behind an earlier pass.
"""
from __future__ import annotations

import shlex
import ssl
import time
import urllib.error
import urllib.request

from . import host as hostmod


def _url(base: str, path: str) -> str:
    return base.rstrip("/") + (path if path.startswith("/") else "/" + path)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Report a redirect's own status code, like curl does without -L."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _local_status(url: str, method: str, headers: dict, timeout: int = 25) -> int:
    req = urllib.request.Request(url, method=method, headers={str(k): str(v) for k, v in headers.items()})
    req.add_header("Cache-Control", "no-cache")
    if not any(k.lower() == "user-agent" for k in headers):
        req.add_header("User-Agent", "Mozilla/5.0 (wafguard check)")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:  # connection reset, TLS error, timeout: no HTTP status
        return 0


def _host_statuses(cfg: dict, base: str, cases: list) -> list:
    lines = []
    for i, case in enumerate(cases):
        parts = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "25",
                 "-X", case["method"], "-H", "Cache-Control: no-cache"]
        if not any(k.lower() == "user-agent" for k in case["headers"]):
            parts += ["-A", "Mozilla/5.0 (wafguard check)"]
        for k, v in case["headers"].items():
            parts += ["-H", f"{k}: {v}"]
        parts.append(_url(base, case["path"]))
        cmd = " ".join(shlex.quote(p) for p in parts)
        # curl prints the status even when it exits non-zero after a response.
        lines.append(f'code=$({cmd} 2>/dev/null); echo "CASE{i}=${{code:-000}}"')
    out = hostmod.shell(cfg, "\n".join(lines), timeout=60 + 30 * len(cases))
    codes = {}
    for line in out.splitlines():
        if line.startswith("CASE") and "=" in line:
            k, v = line.split("=", 1)
            try:
                codes[int(k[4:])] = int(v.strip()[-3:] or 0)
            except ValueError:
                codes[int(k[4:])] = 0
    return [codes.get(i, 0) for i in range(len(cases))]


def run_checks(cfg: dict, base_url: str, say=print, wait_first: bool = True) -> bool:
    chk = cfg["checks"]
    cases = chk["cases"]
    if not cases:
        say("[checks] no [[checks.cases]] configured")
        return True
    if wait_first and chk["settle_seconds"]:
        # The attachment fails open for a few seconds after every NGINX reload.
        say(f"[checks] settling {chk['settle_seconds']}s before testing")
        time.sleep(int(chk["settle_seconds"]))
    run_from = chk["run_from"] if cfg["host"]["target"] != "script" else "local"
    codes: list = []
    attempts = int(chk["retries"]) + 1
    for attempt in range(1, attempts + 1):
        if run_from == "host":
            codes = _host_statuses(cfg, base_url, cases)
        else:
            codes = [_local_status(_url(base_url, c["path"]), c["method"], c["headers"]) for c in cases]
        bad = sum(1 for c, code in zip(cases, codes) if code != int(c["expect"]))
        if not bad or attempt == attempts:
            break
        say(f"[checks] {bad} case(s) not as expected yet, retrying in {chk['retry_delay_seconds']}s "
            f"(the agent may still be syncing policy)")
        time.sleep(int(chk["retry_delay_seconds"]))
    ok = True
    say(f"[checks] base URL {base_url} (requests sent from: {run_from})")
    for case, got in zip(cases, codes):
        want = int(case["expect"])
        ok &= got == want
        say(f"  {'PASS' if got == want else 'FAIL'}  {case['name']}: expected {want}, got {got or 'no response'}")
    return ok
