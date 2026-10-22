"""wafguard command line.

  python -m wafguard init                 create .env from .env.example
  python -m wafguard check   -c CONFIG    verify API keys (and SSH to the host)
  python -m wafguard apply   -c CONFIG    build or update everything, then run checks
  python -m wafguard test    -c CONFIG    run the configured checks again
  python -m wafguard status  -c CONFIG    show the asset, agent and host state
  python -m wafguard mode    -c CONFIG learn|prevent
  python -m wafguard token   -c CONFIG --out FILE   (for target = "script")
  python -m wafguard destroy -c CONFIG    remove everything wafguard created
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import __version__
from . import checks as checkmod
from . import host as hostmod
from .api import PRACTICE_MODES, WafApi, WafApiError, build_action, build_match, source_identifier_input
from .config import ConfigError, internal_url_variants, load_config, slug

ROOT = Path.cwd()
DEFAULT_CONFIG = "config/muse.toml"


def say(msg: str = "") -> None:
    print(msg, flush=True)


# --------------------------------------------------------------------------- env / state
def load_env(path: Path) -> dict:
    values = {}
    if path.is_file():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("CPWAF_CLIENT_ID", "CPWAF_ACCESS_KEY", "CPWAF_AUTH_URL"):
        if os.environ.get(k):
            values[k] = os.environ[k]
    return values


def api_from_env(env_path: Path) -> WafApi:
    env = load_env(env_path)
    missing = [k for k in ("CPWAF_CLIENT_ID", "CPWAF_ACCESS_KEY", "CPWAF_AUTH_URL") if not env.get(k)]
    if missing:
        raise WafApiError(f"missing {', '.join(missing)} in {env_path} (run 'python -m wafguard init' and fill it in)")
    return WafApi(env["CPWAF_CLIENT_ID"], env["CPWAF_ACCESS_KEY"], env["CPWAF_AUTH_URL"])


def state_path(cfg: dict) -> Path:
    return ROOT / ".wafguard" / f"state-{slug(cfg['waf']['asset_name'])}.json"


def load_state(cfg: dict) -> dict:
    p = state_path(cfg)
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}


def save_state(cfg: dict, state: dict) -> None:
    p = state_path(cfg)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=1), encoding="utf-8")


def behavior_name(cfg: dict) -> str:
    return f"wafguard rules: {cfg['waf']['asset_name']}"


def public_urls(cfg: dict, state: dict) -> list:
    urls = list(cfg["waf"]["urls"])
    if cfg["expose"]["cloudflare_quick_tunnel"] and state.get("tunnel_url"):
        urls.append(state["tunnel_url"])
    return urls


# --------------------------------------------------------------------------- commands
def cmd_init(args) -> int:
    env = Path(args.env)
    example = Path(__file__).resolve().parent.parent / ".env.example"
    if env.exists():
        say(f"{env} already exists, leaving it as it is")
        return 0
    if example.is_file():
        shutil.copyfile(example, env)
    else:
        env.write_text("CPWAF_CLIENT_ID=\nCPWAF_ACCESS_KEY=\nCPWAF_AUTH_URL=\n", encoding="utf-8")
    try:
        os.chmod(env, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    say(f"created {env}. Paste the Client ID, Secret Key and Authentication URL of a CloudGuard WAF API key into it.")
    return 0


def cmd_check(args) -> int:
    api = api_from_env(Path(args.env))
    info = api.login()
    api.gql("{ getAgentsCount }")
    say(f"[ok] API key accepted by {info['region_host']} (GraphQL path {api._gql_path})")
    if args.config:
        cfg = load_config(args.config)
        say(f"[ok] config {cfg['_path']} is valid ({len(cfg['rules'])} rule(s), {len(cfg['checks']['cases'])} check(s))")
        for w in cfg.get("_warnings", []):
            say(f"[!!] {w}")
        if cfg["host"]["target"] in ("ssh", "local"):
            out = hostmod.shell(cfg, 'echo "uid=$(id -u) os=$(. /etc/os-release; echo $PRETTY_NAME)"')
            if "uid=0" in out:
                say(f"[ok] host reachable with root rights: {out.strip()}")
            else:
                say(f"[!!] host check failed or not root: {out.strip() or 'no answer'}")
                return 1
    return 0


def _ensure_profile(api: WafApi, cfg: dict, state: dict) -> str:
    name = cfg["waf"]["profile_name"]
    pid = state.get("profile_id")
    found = api.find_profile(name)
    if found:
        if pid != found["id"]:
            if pid:
                say(f"[!!] the saved profile ID is stale; using the existing profile '{name}' instead")
            # wafguard only deletes profiles it created itself.
            state["profile_created"] = False
        state["profile_id"] = found["id"]
        say(f"[ok] using profile '{name}'")
        return found["id"]
    pid = api.create_embedded_profile(name, int(cfg["waf"]["max_agents"]))
    state.update(profile_id=pid, profile_created=True, profile_published=False)
    save_state(cfg, state)
    say(f"[ok] created profile '{name}' (Linux / NGINX agent)")
    return pid


def _publish_new_profile(api: WafApi, cfg: dict, state: dict) -> None:
    # The agent installer rejects the token of a profile that was never published
    # ("Unauthorized token", error 102-003), so publish before touching the host.
    if state.get("profile_published", True):
        return
    api.publish()
    state["profile_published"] = True
    save_state(cfg, state)
    say("[ok] published the new profile so agents can register")


def _ensure_asset(api: WafApi, cfg: dict, state: dict, profile_id: str, urls: list, adopt: bool = False) -> str:
    waf, h = cfg["waf"], cfg["host"]
    practice = api.find_practice(waf["practice"])
    trigger = api.find_trigger(waf["log_trigger"])
    old_practice = state.get("practice_id")
    src = source_identifier_input(waf["source_identifier"])
    asset = api.get_asset(state["asset_id"]) if state.get("asset_id") else None
    if not asset:
        found = api.find_asset(waf["asset_name"])
        if found and not adopt:
            raise ConfigError(
                f"an asset named '{waf['asset_name']}' already exists and this machine has no wafguard state for it. "
                "Choose another [waf] asset_name, or run 'apply --adopt' to let wafguard manage it "
                "(its URLs, mode and wafguard rules will change, and 'destroy' will delete it).")
        if found:
            say(f"[..] adopting the existing asset '{waf['asset_name']}' (--adopt)")
            state["asset_created"] = False
        asset = api.get_asset(found["id"]) if found else None
    state["practice_id"] = practice["id"]
    if not asset:
        aid = api.create_asset(name=waf["asset_name"], urls=urls, upstream=h["upstream"], profile_id=profile_id,
                               practice_id=practice["id"], trigger_id=trigger["id"], mode=waf["mode"],
                               source_identifier=src)
        state.update(asset_id=aid, asset_created=True)
        save_state(cfg, state)
        say(f"[ok] created asset '{waf['asset_name']}' ({len(urls)} URL(s), practice '{practice['name']}', mode {waf['mode']})")
        return aid
    aid = asset["id"]
    state["asset_id"] = aid
    have = {u["URL"]: u["id"] for u in asset.get("URLs") or []}
    add = [u for u in urls if u not in have]
    remove = [i for u, i in have.items() if u not in urls]
    api.update_asset_urls(aid, add, remove)
    fields = {}
    if (asset.get("upstreamURL") or "") != h["upstream"]:
        fields["upstreamURL"] = h["upstream"]
    have_src = [s for s in asset.get("sourceIdentifiers") or []]
    want_kind = (src or {}).get("sourceIdentifier", "SourceIP")
    have_kind = have_src[0]["sourceIdentifier"] if have_src else "SourceIP"
    if want_kind != have_kind or (src and [v["IdentifierValue"] for v in have_src[0].get("values") or []] != src["values"]):
        if have_src:
            fields["removeSourceIdentifiers"] = [s["id"] for s in have_src]
        if src:
            fields["addSourceIdentifiers"] = [src]
    # The profile that will be enforced must be linked to the asset.
    if profile_id not in [p["id"] for p in asset.get("profiles") or [] if p]:
        fields["addProfiles"] = [profile_id]
    # A changed [waf] practice replaces the practice wafguard attached before.
    have_practices = [w["practice"]["id"] for w in asset.get("practices") or [] if w and w.get("practice")]
    if practice["id"] not in have_practices:
        fields["addPractices"] = [{"practiceId": practice["id"], "mainMode": PRACTICE_MODES[waf["mode"]],
                                   "triggers": [trigger["id"]]}]
        if old_practice and old_practice != practice["id"] and old_practice in have_practices:
            fields["removePractices"] = [old_practice]
    if fields:
        api.update_asset(aid, fields)
    api.set_mode(aid, practice["id"], waf["mode"])
    say(f"[ok] updated asset '{waf['asset_name']}' (+{len(add)} / -{len(remove)} URL(s), mode {waf['mode']})")
    return aid


def _sync_rules(api: WafApi, cfg: dict, state: dict, asset_id: str) -> int:
    name = behavior_name(cfg)
    old_ids = []
    for b in [state.get("behavior_id"), (api.find_behavior(name) or {}).get("id"), *state.get("orphan_behaviors", [])]:
        if b and b not in old_ids:
            old_ids.append(b)
    orphans = []
    for old in old_ids:
        try:
            api.update_asset(asset_id, {"removeBehaviors": [old]})
        except WafApiError:
            pass  # not attached (any more)
        try:
            api.delete_behavior(old)
        except WafApiError as exc:
            # The rule set is a local behavior of the asset: detaching it usually
            # deletes it already, so "does not exist" here means done.
            if "does not exist" in str(exc).lower() or (api.find_behavior(name) or {}).get("id") != old:
                continue
            # Still there: it is detached (no longer applies); keep its ID so
            # 'destroy' or the next apply can try again.
            orphans.append(old)
            say(f"[!!] could not delete the previous rule set ({exc}); it is detached and kept in state for 'destroy'")
    state.pop("behavior_id", None)
    state["orphan_behaviors"] = orphans
    if not orphans:
        state.pop("orphan_behaviors")
    rules = [r for r in cfg["rules"] if r.get("enabled", True)]
    if not rules:
        save_state(cfg, state)
        say("[ok] no custom rules configured")
        return 0
    exceptions = [{"match": build_match(r["match"], r["logic"]), "actions": [build_action(r["action"])],
                   "comment": r["comment"][:250]} for r in rules]
    bid = api.create_exception_behavior(name, asset_id, exceptions)
    asset = api.get_asset(asset_id) or {}
    if bid not in [b["id"] for b in asset.get("behaviors") or []]:
        api.update_asset(asset_id, {"addBehaviors": [bid]})
    state["behavior_id"] = bid
    save_state(cfg, state)
    say(f"[ok] {len(rules)} custom rule(s) attached: " + "; ".join(f"{r['name']} -> {r['action']}" for r in rules))
    return len(rules)


def _publish(api: WafApi, cfg: dict, state: dict, hosts: list, expect_rules: bool) -> None:
    old_version = hostmod.policy_version(cfg) if cfg["host"]["target"] != "script" else None
    say("[..] publishing and enforcing policy")
    api.publish_and_enforce([state["profile_id"]])
    say("[ok] policy enforced in the cloud")
    if cfg["host"]["target"] == "script":
        return
    say("[..] waiting for the agent to pull the new policy (usually 1-2 minutes)")
    if hostmod.wait_for_policy(cfg, hosts, expect_rules, old_version or None):
        say(f"[ok] agent is running policy version {hostmod.policy_version(cfg) or '?'}")
    else:
        say("[!!] the agent has not picked up the policy yet; checks may fail until it does")
    if hostmod.wait_for_attachment(cfg):
        say("[ok] NGINX attachment loaded (traffic is inspected)")
    else:
        say("[!!] the NGINX attachment is not loaded yet; traffic passes uninspected until it is")
    try:
        agents = api.profile_agents(state["profile_id"])
    except WafApiError:
        agents = None
    if agents == []:
        say(f"[!!] no agent is registered to profile '{cfg['waf']['profile_name']}'. If the host agent belongs to "
            "another profile, set [host] reregister_agent = true and apply again.")


def cmd_apply(args) -> int:
    cfg = load_config(args.config)
    api = api_from_env(Path(args.env))
    api.login()
    state = load_state(cfg)
    say(f"wafguard {__version__} applying {cfg['_path']}")
    for w in cfg.get("_warnings", []):
        say(f"[!!] {w}")
    profile_id = _ensure_profile(api, cfg, state)
    _publish_new_profile(api, cfg, state)
    save_state(cfg, state)

    target = cfg["host"]["target"]
    if target == "script":
        out = hostmod.write_script(cfg, "install", ROOT / ".wafguard", profile_id)
        say(f"[ok] wrote {out}. Copy it to the host, export WAFGUARD_TOKEN (see 'wafguard token'), run it as root,")
        say("     then run 'wafguard apply' again with [expose] tunnel off or the tunnel URL added to [waf] urls.")
    else:
        say(f"[..] preparing host {cfg['host']['ssh'] or 'localhost'} (NGINX, CloudGuard WAF agent"
            f"{', Cloudflare quick tunnel' if cfg['expose']['cloudflare_quick_tunnel'] else ''})")
        token = api.profile_token(profile_id)
        known = [state["tunnel_url"]] if cfg["expose"]["cloudflare_quick_tunnel"] and state.get("tunnel_url") else []
        markers = hostmod.run(cfg, hostmod.render(cfg, "install", profile_id, known), token=token)
        del token
        for w in markers.get("WAFGUARD_WARNING", []):
            say(f"[!!] host: {w}")
        say(f"[ok] host ready: nginx {markers.get('WAFGUARD_NGINX', '?')}, agent {markers.get('WAFGUARD_AGENT', '?')}, "
            f"attachment {markers.get('WAFGUARD_ATTACHMENT', 'not confirmed')}")
        if markers.get("WAFGUARD_TUNNEL_URL"):
            if state.get("tunnel_url") and state["tunnel_url"] != markers["WAFGUARD_TUNNEL_URL"]:
                say("[..] the quick tunnel URL changed since the last run; updating the asset")
            state["tunnel_url"] = markers["WAFGUARD_TUNNEL_URL"]
            say(f"[ok] public HTTPS URL (Cloudflare quick tunnel): {state['tunnel_url']}")
        if not cfg["expose"]["cloudflare_quick_tunnel"]:
            state.pop("tunnel_url", None)  # turned off: forget the old URL
        save_state(cfg, state)

    pubs = public_urls(cfg, state)
    if not pubs:
        say("[!!] no public URL known yet; add [waf] urls or enable the quick tunnel")
        return 1
    tls_port = int(cfg["host"]["tls_port"]) if cfg["host"]["tls_cert"] else None
    asset_urls = internal_url_variants(pubs, int(cfg["host"]["listen_port"]), tls_port)
    asset_id = _ensure_asset(api, cfg, state, profile_id, asset_urls, adopt=args.adopt)
    nrules = _sync_rules(api, cfg, state, asset_id)
    hosts = sorted({urlparse(u).hostname for u in pubs})
    _publish(api, cfg, state, hosts, nrules > 0)
    save_state(cfg, state)

    say("")
    say("Protected site: " + ", ".join(pubs))
    if cfg["host"]["echo_path"]:
        say(f"Header echo (through the WAF): {pubs[0].rstrip('/')}{cfg['host']['echo_path']}")
    if args.no_checks or target == "script":
        return 0
    return 0 if checkmod.run_checks(cfg, pubs[-1] if cfg["expose"]["cloudflare_quick_tunnel"] else pubs[0], say) else 2


def cmd_test(args) -> int:
    cfg = load_config(args.config)
    state = load_state(cfg)
    pubs = public_urls(cfg, state)
    if not pubs:
        say("no public URL known; run 'apply' first")
        return 1
    base = pubs[-1] if cfg["expose"]["cloudflare_quick_tunnel"] and state.get("tunnel_url") else pubs[0]
    return 0 if checkmod.run_checks(cfg, base, say, wait_first=False) else 2


def cmd_status(args) -> int:
    cfg = load_config(args.config)
    state = load_state(cfg)
    api = api_from_env(Path(args.env))
    api.login()
    asset = api.get_asset(state["asset_id"]) if state.get("asset_id") else None
    if not asset:
        say(f"asset '{cfg['waf']['asset_name']}' not found (run 'apply')")
    else:
        say(f"asset    : {asset['name']}")
        for p in asset.get("practices") or []:
            say(f"practice : {p['practice']['name']} ({p.get('mainMode')})")
        say("urls     : " + ", ".join(u["URL"] for u in asset.get("URLs") or []))
        say("behaviors: " + (", ".join(b["name"] for b in asset.get("behaviors") or []) or "none"))
        srcs = asset.get("sourceIdentifiers") or []
        say("source id: " + (", ".join(s["sourceIdentifier"] for s in srcs) or "SourceIP (default)"))
    if state.get("profile_id"):
        try:
            agents = api.profile_agents(state["profile_id"])
        except WafApiError:
            agents = []
        say(f"agents   : {len(agents)} registered to profile '{cfg['waf']['profile_name']}'")
        for a in agents:
            seen = a.get("lastSeen")
            try:
                seen = datetime.fromtimestamp(int(seen) / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            except (TypeError, ValueError, OSError):
                pass
            say(f"  {a.get('name')}: {a.get('status')}, policy version {a.get('policyVersion')}, last seen {seen}")
    if cfg["host"]["target"] != "script":
        # cpnano colours its output; strip the escape codes before matching line starts.
        out = hostmod.shell(cfg, "cpnano -s 2>/dev/null | sed 's/\\x1b\\[[0-9;]*m//g' "
                                 "| grep -E '^(Status|Policy version|Last policy update|Registration status)' | head -4; "
                                 "systemctl is-active nginx 2>/dev/null | sed 's/^/nginx: /'; "
                                 "systemctl is-active wafguard-tunnel 2>/dev/null | sed 's/^/tunnel: /'")
        say("host     :")
        for line in out.strip().splitlines():
            say("  " + line)
    if state.get("tunnel_url"):
        say(f"tunnel   : {state['tunnel_url']}")
    return 0


def cmd_mode(args) -> int:
    cfg = load_config(args.config)
    state = load_state(cfg)
    if not state.get("asset_id"):
        say("run 'apply' first")
        return 1
    api = api_from_env(Path(args.env))
    api.login()
    practice = api.find_practice(cfg["waf"]["practice"])
    api.set_mode(state["asset_id"], practice["id"], args.mode)
    hosts = sorted({urlparse(u).hostname for u in public_urls(cfg, state)})
    _publish(api, cfg, state, hosts, bool(state.get("behavior_id")))
    say(f"[ok] asset mode is now {args.mode}. Set [waf] mode = \"{args.mode}\" in the config to keep it on the next apply.")
    return 0


def cmd_token(args) -> int:
    cfg = load_config(args.config)
    state = load_state(cfg)
    if not state.get("profile_id"):
        say("run 'apply' first so the profile exists")
        return 1
    api = api_from_env(Path(args.env))
    api.login()
    out = Path(args.out)
    token = api.profile_token(state["profile_id"])
    # Created with owner-only permissions from the start (POSIX), LF line ending
    # (a CRLF would break registration on the Linux host).
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(token + "\n")
    del token
    note = " On Windows, restrict access to this file yourself." if os.name == "nt" else ""
    say(f"[ok] agent registration token written to {out} (keep it secret; it lets agents join your profile).{note}")
    return 0


def cmd_destroy(args) -> int:
    cfg = load_config(args.config)
    state = load_state(cfg)
    if not args.yes:
        try:
            reply = input(f"Remove asset '{cfg['waf']['asset_name']}', its rules"
                          f"{', the profile' if state.get('profile_created') else ''} and the host setup? [y/N] ")
        except EOFError:
            reply = ""  # no terminal (CI): use --yes
        if reply.strip().lower() not in ("y", "yes"):
            say("cancelled")
            return 1
    api = api_from_env(Path(args.env))
    api.login()
    problems = 0

    def attempt(what: str, fn, still_exists=None) -> bool:
        """Run a cloud step. A failure counts as done only if the object is
        verifiably gone (a re-run after a partial destroy)."""
        nonlocal problems
        try:
            fn()
            return True
        except WafApiError as exc:
            present = True
            if still_exists is not None:
                try:
                    present = bool(still_exists())
                except WafApiError:
                    present = True
            if not present:
                say(f"[ok] {what}: already gone")
                return True
            say(f"[!!] {what}: {exc}")
            problems += 1
            return False

    changed = False
    name = cfg["waf"]["asset_name"]
    asset_id = state.get("asset_id")
    if not asset_id:
        found = api.find_asset(name)
        if found and not args.adopt:
            say(f"[!!] an asset named '{name}' exists but wafguard has no state for it; leaving it alone "
                "(use 'destroy --adopt' to delete it anyway)")
        elif found:
            asset_id = found["id"]
    bids = []
    for b in [state.get("behavior_id"), (api.find_behavior(behavior_name(cfg)) or {}).get("id"),
              *state.get("orphan_behaviors", [])]:
        if b and b not in bids:
            bids.append(b)
    left = []
    for bid in bids:
        if asset_id:
            try:
                api.update_asset(asset_id, {"removeBehaviors": [bid]})
            except WafApiError:
                pass
        if attempt("custom rules", lambda: api.delete_behavior(bid),
                   lambda: (api.find_behavior(behavior_name(cfg)) or {}).get("id") == bid):
            changed = True
        else:
            left.append(bid)
    state.pop("behavior_id", None)
    if left:
        state["orphan_behaviors"] = left  # keep for the next destroy
    else:
        state.pop("orphan_behaviors", None)
    save_state(cfg, state)
    if bids and not left:
        say("[ok] custom rules removed")
    if asset_id and attempt("asset", lambda: api.delete_asset(asset_id), lambda: api.get_asset(asset_id)):
        state.pop("asset_id", None)
        save_state(cfg, state)
        changed = True
        say("[ok] asset removed")
    pid = state.get("profile_id")
    if pid and (state.get("profile_created") or args.delete_profile):
        if changed:
            # Publish the asset removal first; enforcing is pointless because the
            # agent is uninstalled next (and fails once the profile is gone).
            attempt("publish before profile removal", api.publish)
            changed = False
        if attempt("profile", lambda: api.delete_profile(pid),
                   lambda: (api.find_profile(cfg["waf"]["profile_name"]) or {}).get("id") == pid):
            for k in ("profile_id", "profile_created", "profile_published"):
                state.pop(k, None)
            save_state(cfg, state)
            changed = True
            say("[ok] profile removed")
    elif pid and changed:
        # The profile stays (wafguard did not create it): enforce so its agents
        # actually drop the removed asset and rules.
        if attempt("publish and enforce", lambda: api.publish_and_enforce([pid])):
            say("[ok] changes published and enforced on the kept profile")
        changed = False
    if changed and attempt("publish", api.publish):
        say("[ok] changes published")
    if cfg["host"]["target"] != "script" and not args.keep_host:
        say("[..] removing the host setup")
        markers = hostmod.run(cfg, hostmod.render(cfg, "uninstall"))
        say(f"[ok] host cleaned: nginx {markers.get('WAFGUARD_NGINX', '?')}, agent {markers.get('WAFGUARD_AGENT', 'unchanged')}, "
            f"tunnel {markers.get('WAFGUARD_TUNNEL', 'unchanged')}")
        for w in markers.get("WAFGUARD_WARNING", []):
            say(f"[!!] host: {w}")
    if problems:
        say(f"[!!] {problems} cloud object(s) could not be removed; state kept in {state_path(cfg)}")
        return 1
    p = state_path(cfg)
    if p.exists():
        p.unlink()
    return 0


# --------------------------------------------------------------------------- main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wafguard", description="Protect a site with CloudGuard WAF from API keys and a TOML file.")
    ap.add_argument("--version", action="version", version=f"wafguard {__version__}")
    ap.add_argument("--env", default=".env", help="file with CPWAF_CLIENT_ID, CPWAF_ACCESS_KEY, CPWAF_AUTH_URL (default .env)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def with_config(p, required=True):
        p.add_argument("-c", "--config", default=DEFAULT_CONFIG if required else None,
                       help=f"TOML config (default {DEFAULT_CONFIG})" if required
                       else "TOML config (optional; without it only the API key is checked)")
        return p

    sub.add_parser("init", help="create .env from .env.example").set_defaults(fn=cmd_init)
    with_config(sub.add_parser("check", help="verify API keys, config and host access"), required=False).set_defaults(fn=cmd_check)
    p = with_config(sub.add_parser("apply", help="build or update the protection, then run checks"))
    p.add_argument("--no-checks", action="store_true", help="skip the replay checks at the end")
    p.add_argument("--adopt", action="store_true",
                   help="manage an existing asset with the same name (it will be changed, and destroy deletes it)")
    p.set_defaults(fn=cmd_apply)
    with_config(sub.add_parser("test", help="run the configured checks")).set_defaults(fn=cmd_test)
    with_config(sub.add_parser("status", help="show asset, agent and host state")).set_defaults(fn=cmd_status)
    p = with_config(sub.add_parser("mode", help="switch the asset between learn and prevent"))
    p.add_argument("mode", choices=["learn", "prevent"])
    p.set_defaults(fn=cmd_mode)
    p = with_config(sub.add_parser("token", help="write the agent registration token to a file (target = script)"))
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_token)
    p = with_config(sub.add_parser("destroy", help="remove everything wafguard created"))
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p.add_argument("--keep-host", action="store_true", help="leave NGINX, the agent and the tunnel on the host")
    p.add_argument("--delete-profile", action="store_true", help="also delete a profile wafguard did not create")
    p.add_argument("--adopt", action="store_true", help="also delete an asset with this name that wafguard has no state for")
    p.set_defaults(fn=cmd_destroy)

    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (ConfigError, WafApiError, hostmod.HostError) as exc:
        say(f"[error] {exc}")
        return 1
    except KeyboardInterrupt:
        say("interrupted")
        return 130
