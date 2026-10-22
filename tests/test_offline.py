"""Offline tests: no network, no SSH, no API calls.

Run from the project root:  python -m unittest discover -s tests -v
(Python 3.11+, or Python 3.10 with 'pip install tomli')
"""
import json
import re
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wafguard import host as hostmod  # noqa: E402
from wafguard.api import build_action, build_match, source_identifier_input  # noqa: E402
from wafguard.cli import load_env  # noqa: E402
from wafguard.config import ConfigError, internal_url_variants, load_config, slug  # noqa: E402

MUSE_REGEX = r'^\s*("Chromium";v="[0-9]+",\s*"Not[^"]*";v="[0-9]+"|"Not[^"]*";v="[0-9]+",\s*"Chromium";v="[0-9]+")\s*$'


def write_cfg(text: str) -> Path:
    fh = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8")
    fh.write(textwrap.dedent(text))
    fh.close()
    return Path(fh.name)


MINIMAL = """
[waf]
asset_name = "t"
urls = ["https://shop.example.com"]
[host]
target = "ssh"
ssh = "root@waf.example.com"
"""


class ShippedConfigs(unittest.TestCase):
    def test_all_shipped_configs_load(self):
        files = [ROOT / "config" / "muse.toml", *sorted((ROOT / "config" / "examples").glob("*.toml"))]
        self.assertGreaterEqual(len(files), 3)
        for f in files:
            with self.subTest(config=f.name):
                cfg = load_config(f)
                self.assertTrue(cfg["waf"]["asset_name"])

    def test_muse_rule_is_the_validated_pattern(self):
        cfg = load_config(ROOT / "config" / "muse.toml")
        rule = cfg["rules"][0]
        self.assertEqual(rule["action"], "drop")
        self.assertEqual([c["key"] for c in rule["match"]], ["headerName", "headerValue"])
        self.assertEqual(rule["match"][1]["value"], MUSE_REGEX)
        self.assertFalse(cfg["rules"][1]["enabled"], "the facebookexternalhit rule must ship disabled")

    def test_muse_regex_classifies_brand_lists(self):
        rx = re.compile(MUSE_REGEX)
        blocked = ['"Chromium";v="155", "Not(A:Brand";v="24"', '"Not(A:Brand";v="24", "Chromium";v="155"']
        allowed = ['"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"',
                   '"Not(A:Brand";v="24", "Chromium";v="155", "Google Chrome";v="155"',
                   '"Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24"',
                   '"Brave";v="155", "Chromium";v="155", "Not(A:Brand";v="24"']
        for v in blocked:
            self.assertRegex(v, rx)
        for v in allowed:
            self.assertNotRegex(v, rx)

    def test_muse_check_cases_match_the_rule(self):
        cfg = load_config(ROOT / "config" / "muse.toml")
        rx = re.compile(MUSE_REGEX)
        for case in cfg["checks"]["cases"]:
            ch = case["headers"].get("Sec-CH-UA")
            if ch is None:
                continue
            with self.subTest(case=case["name"]):
                self.assertEqual(bool(rx.search(ch)), case["expect"] == 403)


class Validation(unittest.TestCase):
    def test_minimal_config_gets_defaults(self):
        cfg = load_config(write_cfg(MINIMAL))
        self.assertEqual(cfg["waf"]["mode"], "learn")
        self.assertEqual(cfg["host"]["listen_port"], 8080)
        self.assertEqual(cfg["host"]["sudo"], "auto")
        self.assertEqual(cfg["checks"]["run_from"], "host")

    def bad(self, text, fragment):
        with self.assertRaises(ConfigError) as ctx:
            load_config(write_cfg(text))
        self.assertIn(fragment, str(ctx.exception))

    def test_requires_asset_name(self):
        self.bad('[waf]\nurls=["https://a.example.com"]\n[host]\nssh="root@h"\n', "asset_name")

    def test_requires_url_or_tunnel(self):
        self.bad('[waf]\nasset_name="t"\n[host]\nssh="root@h"\n', "urls")

    def test_rejects_unknown_rule_key(self):
        self.bad(MINIMAL + '[[rules]]\nname="r"\nmatch=[{key="bogus", value="x"}]\n', "unknown match key")

    def test_rejects_bad_action(self):
        self.bad(MINIMAL + '[[rules]]\nname="r"\naction="block"\nmatch=[{key="url", value="/x"}]\n', "action")

    def test_rejects_duplicate_rule_names(self):
        rule = '[[rules]]\nname="r"\nmatch=[{key="url", value="/x"}]\n'
        self.bad(MINIMAL + rule + rule, "duplicate")

    def test_rejects_demo_with_remote_upstream(self):
        self.bad(MINIMAL + 'upstream="http://10.0.0.5:80"\ndemo_upstream=true\n', "demo_upstream")

    def test_rejects_half_tls(self):
        self.bad(MINIMAL + 'tls_cert="/etc/c.pem"\n', "tls_cert")

    def test_ssh_required_for_ssh_target(self):
        self.bad('[waf]\nasset_name="t"\nurls=["https://a.example.com"]\n[host]\ntarget="ssh"\n', "ssh is required")

    def test_shipped_configs_have_no_regex_warnings(self):
        for f in [ROOT / "config" / "muse.toml", *sorted((ROOT / "config" / "examples").glob("*.toml"))]:
            with self.subTest(config=f.name):
                self.assertEqual(load_config(f).get("_warnings", []), [])

    def test_unanchored_header_value_warns(self):
        cfg = load_config(write_cfg(MINIMAL + '[[rules]]\nname="r"\n'
                                    'match=[{key="headerName", value="user-agent"}, {key="headerValue", value="gptbot"}]\n'))
        self.assertEqual(len(cfg["_warnings"]), 1)
        self.assertIn(".*(gptbot).*", cfg["_warnings"][0])

    def test_key_aliases_and_suppresslog(self):
        cfg = load_config(write_cfg(MINIMAL + '[[rules]]\nname="r"\naction="suppresslog"\n'
                                    'match=[{key="header-value", value="x"}, {key="source_ip", value="198.51.100.0/24"}]\n'))
        r = cfg["rules"][0]
        self.assertEqual([c["key"] for c in r["match"]], ["headerValue", "sourceIP"])
        self.assertEqual(r["action"], "suppressLog")


class ApiFormats(unittest.TestCase):
    def test_single_condition_is_a_leaf(self):
        m = json.loads(build_match([{"key": "hostName", "value": "www.example.com"}]))
        self.assertEqual(m, {"type": "condition", "op": "equals", "key": "hostName", "value": ["www.example.com"]})

    def test_multiple_conditions_are_an_operator_node(self):
        m = json.loads(build_match([{"key": "headerName", "value": "sec-ch-ua"},
                                    {"key": "headerValue", "value": MUSE_REGEX}], "and"))
        self.assertEqual(m["type"], "operator")
        self.assertEqual(m["op"], "and")
        self.assertEqual(m["items"][1]["value"], [MUSE_REGEX])

    def test_list_values_are_kept(self):
        m = json.loads(build_match([{"key": "countryCode", "value": ["AA", "BB"], "op": "in"}]))
        self.assertEqual(m["value"], ["AA", "BB"])
        self.assertEqual(m["op"], "in")

    def test_action_string(self):
        self.assertEqual(json.loads(build_action("drop")), {"key": "action", "value": "drop"})

    def test_source_identifiers(self):
        self.assertIsNone(source_identifier_input("source-ip"))
        self.assertEqual(source_identifier_input("x-forwarded-for"), {"sourceIdentifier": "XForwardedFor", "values": []})
        self.assertEqual(source_identifier_input("header:True-Client-IP"), {"sourceIdentifier": "HeaderKey", "values": ["True-Client-IP"]})
        self.assertEqual(source_identifier_input("cookie:session"), {"sourceIdentifier": "Cookie", "values": ["session"]})
        with self.assertRaises(ValueError):
            source_identifier_input("nonsense")


class UrlVariants(unittest.TestCase):
    def test_variants_cover_how_nginx_sees_the_request(self):
        v = internal_url_variants(["https://shop.example.com"], 8080, None)
        self.assertEqual(v, ["https://shop.example.com", "http://shop.example.com", "http://shop.example.com:8080"])

    def test_tls_variants(self):
        v = internal_url_variants(["https://shop.example.com"], 8080, 8443)
        self.assertIn("https://shop.example.com:8443", v)

    def test_no_duplicates(self):
        v = internal_url_variants(["http://a.example.com", "http://a.example.com/"], 8080, None)
        self.assertEqual(len(v), len(set(v)))

    def test_slug(self):
        self.assertEqual(slug("My Shop Asset!"), "my-shop-asset")


class HostScripts(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config(ROOT / "config" / "muse.toml")

    def test_render_has_variables_and_body(self):
        for which in ("install", "uninstall"):
            s = hostmod.render(self.cfg, which)
            self.assertTrue(s.startswith("#!/usr/bin/env bash"))
            self.assertIn("WG_LISTEN_PORT=8080", s)
            self.assertIn("WAFGUARD_DONE=1", s)

    def test_body_is_wrapped_so_commands_cannot_eat_the_script(self):
        # Commands such as the agent uninstaller read stdin; with 'bash -s' they
        # would swallow the rest of the script unless bash parsed it all first.
        for which in ("install", "uninstall"):
            s = hostmod.render(self.cfg, which)
            self.assertIn("\n__wafguard_main() {\n", s)
            self.assertTrue(s.endswith("\n}\n__wafguard_main </dev/null\n"))

    def test_rendered_scripts_parse_in_bash(self):
        import shutil
        import subprocess
        bash = shutil.which("bash")
        # On Windows a bare "bash" may be the WSL launcher in System32; use the resolved path.
        if not bash or "system32" in bash.lower():
            self.skipTest("bash not available")
        for which in ("install", "uninstall"):
            with self.subTest(script=which), tempfile.TemporaryDirectory() as d:
                path = Path(d) / f"{which}.sh"
                path.write_text(hostmod.render(self.cfg, which), encoding="utf-8", newline="\n")
                proc = subprocess.run([bash, "-n", path.as_posix()], capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))

    def test_echo_is_proxied_not_returned_in_the_public_server(self):
        s = hostmod.render(self.cfg, "install")
        self.assertIn('echo "        proxy_pass http://127.0.0.1:${WG_ECHO_PORT};"', s)

    def test_token_travels_only_on_stdin(self):
        secret = "TOKEN-SHOULD-NEVER-APPEAR-ON-ARGV"
        captured = {}

        def fake_run(cmd, input=None, **kw):
            captured["cmd"], captured["input"] = cmd, input.decode("utf-8")
            return mock.Mock(returncode=0, stdout=b"WAFGUARD_DONE=1\n", stderr=b"")

        with mock.patch.object(hostmod.subprocess, "run", side_effect=fake_run):
            hostmod.run(self.cfg, hostmod.render(self.cfg, "install"), token=secret)
        self.assertNotIn(secret, " ".join(captured["cmd"]))
        self.assertTrue(captured["input"].startswith("IFS= read -r WAFGUARD_TOKEN\n" + secret + "\n"))
        self.assertNotIn(secret, hostmod.render(self.cfg, "install"))

    def test_stdin_is_bytes_with_lf_only(self):
        captured = {}

        def fake_run(cmd, input=None, **kw):
            captured["input"] = input
            return mock.Mock(returncode=0, stdout=b"WAFGUARD_DONE=1\n", stderr=b"")

        with mock.patch.object(hostmod.subprocess, "run", side_effect=fake_run):
            hostmod.run(self.cfg, "echo a\r\necho b\n", token="t")
        self.assertIsInstance(captured["input"], bytes)
        self.assertNotIn(b"\r", captured["input"])

    def test_token_is_redacted_from_host_errors(self):
        secret = "cp-us-SECRET-TOKEN"
        leak = mock.Mock(returncode=127, stdout=b"", stderr=("bash: " + secret + ": command not found").encode())
        with mock.patch.object(hostmod.subprocess, "run", return_value=leak):
            with self.assertRaises(hostmod.HostError) as ctx:
                hostmod.run(self.cfg, "true", token=secret)
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("<redacted-token>", str(ctx.exception))

    def test_written_script_has_no_token_and_requires_one(self):
        with tempfile.TemporaryDirectory() as d:
            p = hostmod.write_script(self.cfg, "install", Path(d))
            body = p.read_text(encoding="utf-8")
            self.assertIn("WAFGUARD_TOKEN:?", body)
            self.assertNotIn("\r\n", body)

    def test_host_error_on_marker(self):
        with mock.patch.object(hostmod.subprocess, "run",
                               return_value=mock.Mock(returncode=1, stdout=b"WAFGUARD_ERROR=boom\n", stderr=b"")):
            with self.assertRaises(hostmod.HostError) as ctx:
                hostmod.run(self.cfg, "true")
            self.assertIn("boom", str(ctx.exception))

    def test_ssh_command_root_and_alias(self):
        self.cfg["host"]["ssh"] = "root@waf.example.com"
        self.assertEqual(hostmod._command(self.cfg)[-1], "bash -s")
        self.cfg["host"]["ssh"] = "admin@waf.example.com"
        self.assertEqual(hostmod._command(self.cfg)[-1], "sudo -n bash -s")
        self.cfg["host"]["ssh"] = "my-alias"
        self.assertIn("id -u", hostmod._command(self.cfg)[-1])
        self.cfg["host"]["sudo"] = False
        self.assertEqual(hostmod._command(self.cfg)[-1], "bash -s")


class StrictApiErrors(unittest.TestCase):
    """Mutations that fail come back as data:{field:null} plus errors; never treat that as success."""

    def api_with(self, response):
        from wafguard.api import WafApi
        api = WafApi("id", "key", "https://auth.example.com/auth/external")
        api._token, api._token_expiry, api._gql_path = "t", 9e18, "/app/waf/graphql/V1"
        api._post = mock.Mock(return_value=(200, response))
        return api

    def test_errors_with_null_field_raise(self):
        from wafguard.api import WafApiError
        api = self.api_with({"data": {"deleteAsset": None}, "errors": [{"message": "asset is in use"}]})
        with self.assertRaises(WafApiError) as ctx:
            api.delete_asset("a")
        self.assertIn("asset is in use", str(ctx.exception))

    def test_false_result_raises(self):
        from wafguard.api import WafApiError
        api = self.api_with({"data": {"deleteProfile": False}})
        with self.assertRaises(WafApiError):
            api.delete_profile("p")

    def test_null_create_raises_clean_error(self):
        from wafguard.api import WafApiError
        api = self.api_with({"data": {"newWebApplicationAsset": None}})
        with self.assertRaises(WafApiError):
            api.create_asset(name="n", urls=[], upstream="http://a", profile_id="p", practice_id="x",
                             trigger_id="t", mode="prevent", source_identifier=None)

    def test_partial_data_allowed_for_lookups(self):
        api = self.api_with({"data": {"getProfiles": [{"id": "1", "name": "p"}]},
                             "errors": [{"message": "Enum cannot represent value"}]})
        self.assertEqual(api.find_profile("p")["id"], "1")


class NewValidation(unittest.TestCase):
    def bad(self, extra, fragment):
        with self.assertRaises(ConfigError) as ctx:
            load_config(write_cfg(MINIMAL + extra))
        self.assertIn(fragment, str(ctx.exception))

    def test_upstream_path_rejected(self):
        self.bad('upstream = "http://app.example.com:8080/app"\n', "must not contain a path")

    def test_unsafe_tls_path_rejected(self):
        self.bad('tls_cert = "/etc/c.pem; include /x"\ntls_key = "/etc/k.pem"\n', "tls_cert")

    def test_bad_interface_rejected(self):
        self.bad('redirect_from_port = 80\nredirect_interface = "eth0; reboot"\n', "redirect_interface")

    def test_bad_port_rejected(self):
        self.bad('listen_port = 70000\n', "listen_port")

    def test_demo_needs_port(self):
        self.bad('upstream = "http://127.0.0.1"\ndemo_upstream = true\n', "demo_upstream")

    def test_url_with_path_rejected(self):
        with self.assertRaises(ConfigError) as ctx:
            load_config(write_cfg(MINIMAL.replace('"https://shop.example.com"', '"https://shop.example.com/app"')))
        self.assertIn("without a path", str(ctx.exception))

    def test_ipv6_exclude_rejected(self):
        self.bad('redirect_from_port = 80\nredirect_exclude_cidr = "fd00::/8"\n', "IPv4")

    def test_quoted_boolean_rejected(self):
        with self.assertRaises(ConfigError):
            load_config(write_cfg(MINIMAL + '[[rules]]\nname="r"\nenabled="false"\nmatch=[{key="url", value="/x"}]\n'))

    def test_bad_expect_rejected(self):
        with self.assertRaises(ConfigError):
            load_config(write_cfg(MINIMAL + '[[checks.cases]]\nexpect="403"\n'))


class RenderedNginx(unittest.TestCase):
    def test_default_server_and_names(self):
        cfg = load_config(write_cfg(MINIMAL))
        s = hostmod.render(cfg, "install", "profile-1")
        self.assertIn("WG_SERVER_NAMES=shop.example.com", s)
        self.assertIn("WG_PROFILE_ID=profile-1", s)
        self.assertIn('listen_lines " default_server"', s)
        self.assertIn('echo "    listen [::]:${WG_LISTEN_PORT}$1;"', s)
        self.assertIn('return 421;', s)

    def test_known_tunnel_host_is_preseeded(self):
        cfg = load_config(write_cfg(MINIMAL))
        s = hostmod.render(cfg, "install", "p", ["https://abc-def.trycloudflare.com"])
        self.assertIn("WG_SERVER_NAMES='shop.example.com abc-def.trycloudflare.com'", s)


class HostChecks(unittest.TestCase):
    def test_status_survives_curl_nonzero_exit(self):
        from wafguard import checks
        cfg = load_config(ROOT / "config" / "muse.toml")
        with mock.patch.object(hostmod, "shell", return_value="CASE0=403\nCASE1=200\nCASE2=000\n"):
            codes = checks._host_statuses(cfg, "https://x.example.com", cfg["checks"]["cases"][:3])
        self.assertEqual(codes, [403, 200, 0])
        cmd_lines = []
        with mock.patch.object(hostmod, "shell", side_effect=lambda c, cmd, timeout=0: cmd_lines.append(cmd) or ""):
            checks._host_statuses(cfg, "https://x.example.com", cfg["checks"]["cases"][:1])
        self.assertIn('code=$(curl', cmd_lines[0])
        self.assertNotIn("|| echo", cmd_lines[0])


class TokenFile(unittest.TestCase):
    def test_token_file_has_lf_only(self):
        from wafguard import cli
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "agent.token"
            fake_api = mock.Mock()
            fake_api.profile_token.return_value = "tok"
            args = mock.Mock(config=str(ROOT / "config" / "muse.toml"), env=".env", out=str(out))
            with mock.patch.object(cli, "load_state", return_value={"profile_id": "p"}), \
                    mock.patch.object(cli, "api_from_env", return_value=fake_api):
                self.assertEqual(cli.cmd_token(args), 0)
            self.assertEqual(out.read_bytes(), b"tok\n")


class EnvFile(unittest.TestCase):
    def test_env_parsing_and_override(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            p.write_text('# comment\nCPWAF_CLIENT_ID="abc"\nCPWAF_ACCESS_KEY=def\nCPWAF_AUTH_URL=https://x.example.com/auth/external\n',
                         encoding="utf-8")
            with mock.patch.dict("os.environ", {"CPWAF_ACCESS_KEY": "from-env"}, clear=False):
                env = load_env(p)
            self.assertEqual(env["CPWAF_CLIENT_ID"], "abc")
            self.assertEqual(env["CPWAF_ACCESS_KEY"], "from-env")


if __name__ == "__main__":
    unittest.main()
