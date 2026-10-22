"""Load and validate a wafguard TOML configuration."""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import urlparse

try:  # Python 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # Python 3.10: pip install tomli
    try:
        import tomli as _toml  # type: ignore
    except ModuleNotFoundError:
        _toml = None

# Exception (custom rule) keys as used by the WAF API. Friendly aliases are accepted.
RULE_KEYS = {
    "hostname": "hostName", "host": "hostName",
    "url": "url", "uri": "url",
    "sourceip": "sourceIP", "source-ip": "sourceIP",
    "sourceidentifier": "sourceIdentifier", "source-identifier": "sourceIdentifier",
    "countrycode": "countryCode", "country-code": "countryCode",
    "countryname": "countryName", "country-name": "countryName",
    "headername": "headerName", "header-name": "headerName",
    "headervalue": "headerValue", "header-value": "headerValue",
    "paramname": "paramName", "param-name": "paramName",
    "paramvalue": "paramValue", "param-value": "paramValue",
    "paramlocation": "paramLocation", "param-location": "paramLocation",
    "indicator": "indicator",
    "protectionname": "protectionName", "protection-name": "protectionName",
}
RULE_ACTIONS = {"drop", "accept", "skip", "suppresslog"}
RULE_OPS = {"equals", "not-equals", "in", "not-in", "exist"}

DEFAULTS = {
    "waf": {
        "profile_name": "wafguard-linux-nginx",
        "practice": "WEB APPLICATION BEST PRACTICE",
        "log_trigger": "Log Trigger",
        "mode": "learn",
        "source_identifier": "source-ip",
        "urls": [],
        "max_agents": 2,
    },
    "host": {
        "target": "ssh",
        "ssh": "",
        "ssh_args": [],
        "sudo": "auto",
        "listen_port": 8080,
        "upstream": "http://127.0.0.1:8000",
        "upstream_host_header": "preserve",
        "demo_upstream": False,
        "header_log": True,
        "echo_path": "",
        "echo_port": 18081,
        "tls_cert": "",
        "tls_key": "",
        "tls_port": 443,
        "redirect_from_port": 0,
        "redirect_interface": "",
        "redirect_exclude_cidr": "",
        "upstream_tls_verify": True,
        "reregister_agent": False,
        "remove_packages_on_destroy": True,
    },
    "expose": {"cloudflare_quick_tunnel": False, "tunnel_metrics_port": 20241},
    "checks": {"run_from": "host", "settle_seconds": 20, "retries": 3, "retry_delay_seconds": 30, "cases": []},
}


HOSTNAME = re.compile(r"[A-Za-z0-9.-]+|\[?[0-9a-fA-F:]+\]?")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/+-]+")


class ConfigError(ValueError):
    pass


def _port(section: dict, key: str) -> None:
    value = section[key]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f"{key} must be a port number between 1 and 65535 (got {value!r})")


def _merge(defaults: dict, given: dict) -> dict:
    out = dict(defaults)
    for k, v in (given or {}).items():
        out[k] = v
    return out


def load_config(path: str | os.PathLike) -> dict:
    if _toml is None:
        raise ConfigError("TOML support missing: use Python 3.11+ or run 'pip install tomli'")
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"config file not found: {p}")
    with p.open("rb") as fh:
        raw = _toml.load(fh)
    cfg = {
        "waf": _merge(DEFAULTS["waf"], raw.get("waf")),
        "host": _merge(DEFAULTS["host"], raw.get("host")),
        "expose": _merge(DEFAULTS["expose"], raw.get("expose")),
        "checks": _merge(DEFAULTS["checks"], raw.get("checks")),
        "rules": raw.get("rules", []),
        "_path": str(p),
    }
    validate(cfg)
    return cfg


def validate(cfg: dict) -> None:
    waf, host, checks = cfg["waf"], cfg["host"], cfg["checks"]
    if not waf.get("asset_name"):
        raise ConfigError("[waf] asset_name is required")
    if waf["mode"] not in ("learn", "detect", "prevent"):
        raise ConfigError("[waf] mode must be learn, detect or prevent")
    sid = str(waf["source_identifier"] or "source-ip").strip().lower()
    if sid not in ("source-ip", "sourceip", "x-forwarded-for", "xff") and not (
            sid.startswith(("header:", "cookie:")) and sid.split(":", 1)[1].strip()):
        raise ConfigError("[waf] source_identifier must be source-ip, x-forwarded-for, header:<name> or cookie:<name>")
    for u in waf["urls"]:
        pu = urlparse(u)
        if pu.scheme not in ("http", "https") or not pu.hostname:
            raise ConfigError(f"[waf] urls: '{u}' must be a full http(s) URL")
        if not HOSTNAME.fullmatch(pu.hostname):
            raise ConfigError(f"[waf] urls: '{u}' has an unsupported host name")
        if pu.path not in ("", "/") or pu.query or pu.fragment:
            # NGINX routes by host name: a path-scoped asset URL would leave the
            # host's other paths reachable without inspection.
            raise ConfigError(f"[waf] urls: '{u}' must be scheme://host[:port] without a path")
    if isinstance(waf["max_agents"], bool) or not isinstance(waf["max_agents"], int) or waf["max_agents"] < 1:
        raise ConfigError("[waf] max_agents must be a whole number of 1 or more")
    if not isinstance(cfg["expose"]["cloudflare_quick_tunnel"], bool):
        raise ConfigError("[expose] cloudflare_quick_tunnel must be true or false")
    for port_key in ("listen_port", "echo_port", "tls_port"):
        _port(host, port_key)
    if host["redirect_from_port"]:
        _port(host, "redirect_from_port")
    _port(cfg["expose"], "tunnel_metrics_port")
    # Values below are written into nginx.conf or iptables commands: allow only safe characters.
    for key in ("tls_cert", "tls_key"):
        if host[key] and not SAFE_PATH.fullmatch(host[key]):
            raise ConfigError(f"[host] {key} must be an absolute path without spaces, quotes, ';' or braces")
    if host["redirect_interface"] and not re.fullmatch(r"[A-Za-z0-9._@-]{1,15}", host["redirect_interface"]):
        raise ConfigError("[host] redirect_interface must be an interface name such as eth0")
    if host["redirect_exclude_cidr"] and not re.fullmatch(r"([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?", host["redirect_exclude_cidr"]):
        raise ConfigError("[host] redirect_exclude_cidr must be an IPv4 address or CIDR such as 10.0.0.0/8")
    for key in ("upstream_tls_verify", "reregister_agent", "demo_upstream", "header_log", "remove_packages_on_destroy"):
        if not isinstance(host[key], bool):
            raise ConfigError(f"[host] {key} must be true or false")
    if host["target"] not in ("ssh", "local", "script"):
        raise ConfigError("[host] target must be ssh, local or script")
    if host["target"] == "ssh" and not host["ssh"]:
        raise ConfigError("[host] ssh is required when target = 'ssh' (for example 'root@host.example.com')")
    if host["sudo"] not in ("auto", True, False):
        raise ConfigError("[host] sudo must be \"auto\", true or false")
    if not isinstance(host["ssh_args"], list):
        raise ConfigError("[host] ssh_args must be a list, for example [\"-i\", \"~/.ssh/id_ed25519\"]")
    up = urlparse(host["upstream"])
    if up.scheme not in ("http", "https") or not up.hostname:
        raise ConfigError("[host] upstream must be a full http(s) URL")
    if not HOSTNAME.fullmatch(up.hostname) or up.query or up.fragment or up.params or up.username:
        raise ConfigError("[host] upstream must be scheme://host[:port] with a plain host name or address")
    if up.path not in ("", "/"):
        # proxy_pass with a URI part rewrites request paths; keep the upstream at its root.
        raise ConfigError("[host] upstream must not contain a path (use http://host:port, not http://host:port/app)")
    if host["demo_upstream"] and (up.hostname not in ("127.0.0.1", "localhost") or up.scheme != "http" or not up.port):
        raise ConfigError("[host] demo_upstream needs a local plain-HTTP upstream with a port, such as http://127.0.0.1:8000")
    if host["upstream_host_header"] not in ("preserve", "upstream"):
        raise ConfigError("[host] upstream_host_header must be 'preserve' or 'upstream'")
    if bool(host["tls_cert"]) != bool(host["tls_key"]):
        raise ConfigError("[host] tls_cert and tls_key must be set together")
    if host["echo_path"] and not re.fullmatch(r"/[A-Za-z0-9._~/-]*", host["echo_path"]):
        raise ConfigError("[host] echo_path must be a plain path such as /__wafguard/echo")
    if not waf["urls"] and not cfg["expose"]["cloudflare_quick_tunnel"]:
        raise ConfigError("set [waf] urls, or enable [expose] cloudflare_quick_tunnel, so the WAF knows which site it protects")
    names = set()
    for i, rule in enumerate(cfg["rules"]):
        where = f"[[rules]] #{i + 1}"
        if not rule.get("name"):
            raise ConfigError(f"{where}: name is required")
        if rule["name"] in names:
            raise ConfigError(f"{where}: duplicate rule name '{rule['name']}'")
        names.add(rule["name"])
        rule.setdefault("enabled", True)
        if not isinstance(rule["enabled"], bool):
            raise ConfigError(f"{where}: enabled must be true or false (not a quoted string)")
        rule.setdefault("logic", "and")
        rule.setdefault("comment", rule["name"])
        rule["action"] = str(rule.get("action", "drop")).lower()
        if rule["action"] not in RULE_ACTIONS:
            raise ConfigError(f"{where}: action must be one of drop, accept, skip, suppressLog")
        if rule["action"] == "suppresslog":
            rule["action"] = "suppressLog"
        if rule["logic"] not in ("and", "or"):
            raise ConfigError(f"{where}: logic must be 'and' or 'or'")
        if not rule.get("match"):
            raise ConfigError(f"{where}: at least one match condition is required")
        for cond in rule["match"]:
            key = RULE_KEYS.get(str(cond.get("key", "")).replace("_", "-").lower()) or RULE_KEYS.get(str(cond.get("key", "")).lower())
            if not key:
                raise ConfigError(f"{where}: unknown match key '{cond.get('key')}'")
            cond["key"] = key
            cond.setdefault("op", "equals")
            if cond["op"] not in RULE_OPS:
                raise ConfigError(f"{where}: op must be one of {sorted(RULE_OPS)}")
            if "value" not in cond:
                raise ConfigError(f"{where}: every match condition needs a value")
            if key == "headerValue":
                for v in (cond["value"] if isinstance(cond["value"], list) else [cond["value"]]):
                    v = str(v)
                    starts = v.startswith(("^", ".*"))
                    ends = v.endswith(("$", ".*"))
                    if not (starts and ends):
                        cfg.setdefault("_warnings", []).append(
                            f"{where} '{rule['name']}': headerValue '{v}' must match the WHOLE header value "
                            f"(verified on a live agent). For a 'contains' match use '.*({v.strip('^$')}).*'.")
    if checks["run_from"] not in ("host", "local"):
        raise ConfigError("[checks] run_from must be 'host' or 'local'")
    for key in ("settle_seconds", "retries", "retry_delay_seconds"):
        if isinstance(checks[key], bool) or not isinstance(checks[key], int) or checks[key] < 0:
            raise ConfigError(f"[checks] {key} must be a whole number of 0 or more")
    for i, case in enumerate(checks["cases"]):
        if "expect" not in case:
            raise ConfigError(f"[[checks.cases]] #{i + 1}: expect (HTTP status) is required")
        if isinstance(case["expect"], bool) or not isinstance(case["expect"], int) or not 100 <= case["expect"] <= 599:
            raise ConfigError(f"[[checks.cases]] #{i + 1}: expect must be an HTTP status such as 200 or 403")
        if not isinstance(case.get("headers", {}), dict):
            raise ConfigError(f"[[checks.cases]] #{i + 1}: headers must be a table, e.g. {{ \"User-Agent\" = \"...\" }}")
        case.setdefault("name", f"case {i + 1}")
        case.setdefault("path", "/")
        case.setdefault("method", "GET")
        case.setdefault("headers", {})


def internal_url_variants(public_urls: list, listen_port: int, tls_port: int | None) -> list:
    """The agent matches a request the way NGINX receives it (scheme, host and
    local port), not the public URL a visitor typed. Register both forms."""
    out = []
    for u in public_urls:
        pu = urlparse(u)
        host = pu.hostname
        for v in (u.rstrip("/"), f"http://{host}", f"http://{host}:{listen_port}",
                  f"https://{host}" if tls_port else None,
                  f"https://{host}:{tls_port}" if tls_port and tls_port != 443 else None):
            if v and v not in out:
                out.append(v)
    return out


def server_names(public_urls: list) -> str:
    """NGINX server_name list for the protected host names (space separated)."""
    seen = []
    for u in public_urls:
        h = urlparse(u).hostname
        if h and h not in seen:
            seen.append(h)
    return " ".join(seen)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "asset"
