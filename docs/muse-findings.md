# What Meta's Muse agent looks like to a web server

Muse is Meta's personal AI agent. It can visit websites for its user. This page
records what a web server actually saw when a real Muse account was asked to
visit a test site, and how CloudGuard WAF handled it. The test ran in October 2026.

**Short version**

- Muse has two web tools. One arrives as Meta's declared crawler (`facebookexternalhit`).
  The other is a real live browser that does not say who it is.
- The live browser's network address changed country from session to session.
  Blocking by IP address, network or country does not work.
- The live browser claims to be Google Chrome in its User-Agent, but its
  `Sec-CH-UA` client hint lists only the `Chromium` brand. Real Chrome and Edge
  add their own brand. That mismatch is the detection signal.
- The default CloudGuard WAF Web Application Best Practice let Muse through. Its
  page loads are not attacks.
- One custom rule on the `Sec-CH-UA` value blocked the real Muse browser. Chrome,
  Edge and Firefox stayed allowed.
- It is a fingerprint, not an identity. Meta can change it, and it also matches
  some legitimate Chromium-based clients. Measure before you block.

The rule is the default example in [`config/muse.toml`](../config/muse.toml).

## Contents

- [Method](#method)
- [The two web tools](#the-two-web-tools)
- [What the live browser sends](#what-the-live-browser-sends)
- [Where the traffic comes from](#where-the-traffic-comes-from)
- [HTTPS on port 443 is required](#https-on-port-443-is-required)
- [The detection signal](#the-detection-signal)
- [Result with CloudGuard WAF](#result-with-cloudguard-waf)
- [Caveats and false positives](#caveats-and-false-positives)
- [Measure before you enforce](#measure-before-you-enforce)
- [The link fetcher (optional rule)](#the-link-fetcher-optional-rule)
- [Outbound context: employees using Muse](#outbound-context-employees-using-muse)
- [If Meta changes the fingerprint](#if-meta-changes-the-fingerprint)
- [Disclaimer](#disclaimer)

## Method

1. A test site ran behind NGINX and the CloudGuard WAF agent, with a header
   echo page and a JSON header log. These are the same pieces this project
   sets up.
2. A real Muse account was asked, in normal chat, to open the site's header
   echo page (`/__wafguard/echo`). The echo page returns a fixed set of request
   headers as text (User-Agent, Accept, Accept-Language, the `Sec-CH-UA`
   headers, Sec-Fetch-Mode, X-Forwarded-For and Signature-Agent), and it is
   served through the WAF.
3. Every prompt used a URL with its own tag in the query string. That way each
   line in the server log could be tied to exactly one prompt.
4. On the server, NGINX wrote a fixed set of request headers for every request
   to a JSON access log (`/var/log/nginx/wafguard.log`). The findings below come from that log and
   from what Muse reported back in the chat.
5. The same requests were then replayed with `curl` to confirm the WAF result
   for Muse and for normal browsers.

You can repeat this with `config/muse.toml`. It turns on `header_log` and
`echo_path`.

## The two web tools

Muse used two different tools to reach the site.

| Muse tool | What reached the server | How it identifies itself |
|---|---|---|
| `browser.open` | One request, for `/robots.txt` only | Meta's declared crawler. User-Agent `facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)`, from Meta's IPv6 address space |
| `browser.browse` | Normal page loads, plus `/favicon.ico` | Not declared. It is a real live browser and looks like Chrome on Linux |

After the `browser.open` request, Muse reported an HTTP 403 error. Our server did
not send that 403. It was produced on Meta's side. The page itself was never
fetched by that tool.

`browser.browse` is the agent itself, driving a browser. This is the one that
matters for blocking.

## What the live browser sends

These headers were the same on every visit by `browser.browse`.

| Header | Value |
|---|---|
| `User-Agent` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36` |
| `Sec-CH-UA` | `"Chromium";v="155", "Not(A:Brand";v="24"` |
| `Sec-CH-UA-Platform` | `"Linux"` |
| `Sec-CH-UA-Mobile` | `?0` |
| `Accept-Language` | `en-US,en;q=0.9` |
| `Accept` | A normal browser value that includes `image/jxl` |
| `Sec-Fetch-Site` | `none` |
| `Sec-Fetch-Mode` | `navigate` |
| `Sec-Fetch-Dest` | `document` |
| `Sec-Fetch-User` | `?1` (see the note below) |

Note: the JSON log and the echo page that this project sets up do not record
`Sec-Fetch-User`, so you cannot reproduce that row with them as they are. To
capture it in the log, add `,"sec_fetch_user":"$http_sec_fetch_user"` (note the
leading comma) just before the closing `}` of the `log_format` line in
`wafguard/templates/install.sh`, then run `python -m wafguard apply` to write
the new NGINX configuration. Without the comma, every log line is invalid JSON.

Headers that were **not** present:

- No `Signature` or `Signature-Agent` header. Muse does not use Web Bot Auth
  (signed agent requests).
- No `From` header.
- No `Via` header.

The browser also requested `/favicon.ico`, like any desktop browser.

## Where the traffic comes from

The live browser's source address changed from one session to the next:

1. First, an address in Cloudflare's network.
2. Then, an address on a Brazilian telecom network.
3. Then, an address in Colombia.

### Why IP, ASN or country blocking fails

- The address changes per session, so a block list is always one session behind.
- The networks are shared. They include a large CDN and consumer telecom
  networks. Blocking them blocks real people.
- The country changes, so geo rules miss the next session.

Do not rely on IP, ASN or country rules to stop this agent. Use a request
property that stays the same, such as the headers above.

## HTTPS on port 443 is required

Before the tunnel was added, the test site was plain HTTP on a non-standard
port. Muse refused to browse it.
Its own egress control returned errors, and nothing reached the server.

Once the site was reachable over HTTPS on port 443, Muse browsed it normally.

This is why `config/muse.toml` turns on the Cloudflare quick tunnel. It gives the
test site a public `https://<random>.trycloudflare.com` URL with a trusted
certificate on port 443, without a domain. It is meant for testing only, and the
URL changes when the tunnel restarts.

On each `apply`, wafguard reads the current tunnel URL from cloudflared's local
metrics endpoint (`/quicktunnel` on `[expose] tunnel_metrics_port`, default
20241) and adds that host name to the asset and to the NGINX `server_name`.
NGINX answers `421` for any host name the asset does not cover, so a request
for an unlisted name never reaches the site uninspected. If the tunnel restarts
outside `apply`, for example after a reboot, the new URL gets `421` until you
run `python -m wafguard apply` again.

If `apply` prints the warning `tunnel URL not found yet`, NGINX is left without
the tunnel host name, even if that URL worked before the apply. Requests
through the tunnel then get `421`. With `config/muse.toml`, where `[waf] urls`
is empty, that is every request. Check `journalctl -u wafguard-tunnel` and run
`apply` again.

There is a second reason HTTPS matters: browsers send `Sec-CH-UA` client hints
only to HTTPS sites. The detection rule below needs that header.

## The detection signal

The live browser's User-Agent says `Chrome/155`. A real Google Chrome build also
sends a `Sec-CH-UA` brand list that includes `"Google Chrome"`. Muse's browser
sends only `"Chromium"` and a placeholder brand.

| Client | `Sec-CH-UA` |
|---|---|
| Muse live browser | `"Chromium";v="155", "Not(A:Brand";v="24"` |
| Google Chrome | `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"` |
| Microsoft Edge | `"Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24"` |
| Firefox, Safari | Not sent |

So the signal is: **a User-Agent that claims Chrome, with a brand list that has
no browser brand, only `Chromium`.**

The rule below checks only `Sec-CH-UA`. It does not look at the User-Agent.
Chromium-based browsers normally put `Chrome/` in their User-Agent anyway, so
the rule blocks a Chromium-only brand list whatever the User-Agent says.

The placeholder brand (`"Not(A:Brand"` here) is deliberate noise added by
Chromium. Its text, version and position in the list change between releases.
The rule therefore accepts any brand that starts with `Not`, any version number,
and both orders.

The rule in `config/muse.toml`:

```toml
[[rules]]
name = "Muse live browser: Chrome UA with Chromium-only client hints"
action = "drop"
logic = "and"
match = [
  { key = "headerName",  value = "sec-ch-ua" },
  { key = "headerValue", value = '^\s*("Chromium";v="[0-9]+",\s*"Not[^"]*";v="[0-9]+"|"Not[^"]*";v="[0-9]+",\s*"Chromium";v="[0-9]+")\s*$' },
]
```

The header value is a regular expression. It matches a `Sec-CH-UA` value with
exactly two entries, `Chromium` and a `Not...` brand, in either order. A third
brand, such as `Google Chrome` or `Microsoft Edge`, makes it not match.

Two matching details, verified on a live agent (see
[api-notes.md](api-notes.md#regular-expressions-in-rule-values)):

- A `headerValue` expression must match the **whole** header value, not a part
  of it. This pattern is anchored with `^` and `$`, so that is what it does.
  For a "contains" match, write `.*(word).*`.
- The cloud stores rule values in lowercase, so matching ignores case in
  practice. `"chromium"` matches as well as `"Chromium"`. You do not need `(?i)`.

One consequence of the lowercasing, not tested separately: uppercase escapes
change meaning. `\S`, `\D`, `\W` and `\B` would become `\s`, `\d`, `\w` and
`\b`. Use classes such as `[^\s]` or `[^0-9]` instead. The Muse pattern uses
only `\s` and `[0-9]`, so it is not affected.

## Result with CloudGuard WAF

### Default practice only

With only the default **Web Application Best Practice** in prevent mode, Muse's
requests were allowed. They are ordinary page loads. There is no attack payload
for the machine-learning engine to stop. This is expected. The practice is built
to stop attacks such as SQL injection, cross-site scripting, command injection
and path traversal, not to identify clients.

### With the custom rule

With the rule above set to `drop`, the real Muse live browser was blocked. Muse
reported the CloudGuard WAF block page ("Attack blocked by web application
protection") back to its user.

### Replay results

The same header sets were replayed through the public URL. The five header
cases below are in the `[[checks.cases]]` of `config/muse.toml`. That file also
has a sixth case: an SQL injection / XSS probe that the best practice should
block (403).

| Case | User-Agent | `Sec-CH-UA` | Result |
|---|---|---|---|
| Muse brand list | Chrome 155 on Linux | `"Chromium";v="155", "Not(A:Brand";v="24"` | 403 (blocked) |
| Muse brand list, other order | Chrome 155 on Linux | `"Not(A:Brand";v="24", "Chromium";v="155"` | 403 (blocked) |
| Google Chrome | Chrome 155 on Windows | `"Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24"` | 200 (allowed) |
| Microsoft Edge | Edge 155 on Windows | `"Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24"` | 200 (allowed) |
| Firefox | Firefox 140 on Linux | not sent | 200 (allowed) |

You can replay one case by hand against your own site:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36' \
  -H 'Sec-CH-UA: "Chromium";v="155", "Not(A:Brand";v="24"' \
  https://www.example.com/
```

Or run all cases with `python -m wafguard test -c config/muse.toml`. With
`run_from = "host"`, as in this file, the requests are sent with `curl` from the
protected host through the public URL. Every attempt runs all cases, and the run
passes only when every case returns its expected status in the same attempt.
If not, wafguard waits and runs the whole set again, up to `retries` times,
because the agent may still be pulling the new policy.

## Caveats and false positives

- **It is a fingerprint, not an identity.** The rule matches how the browser
  behaves today. It does not prove the request came from Muse.
- **Meta can change it at any time.** A browser update or a config change on
  Meta's side can add a brand and stop the rule from matching.
- **Any client can send any header.** An agent that wants to pass can copy
  Chrome's brand list. This rule stops the agent as it behaves today. It is
  not a security boundary.
- **It also matches other clients that send only the Chromium brand:**
  - plain Chromium builds, such as some Linux distribution packages;
  - some Chromium-based forks;
  - automation tools that use their default bundled Chromium, such as
    Playwright and Puppeteer. This can include your own uptime monitors,
    test suites and partners' integrations.
- **Client hints only exist over HTTPS.** On a plain-HTTP site the header is not
  sent, and the rule never matches.

On a production site, find out who else sends this brand list before you drop it.

## Measure before you enforce

1. **Start without blocking.** Set `enabled = false` on the Muse rule, or start
   the asset in learn mode (`mode = "learn"` in `[waf]`). Set
   `header_log = true` (`config/examples/protect-my-site.toml` has it off).

   `python -m wafguard mode learn` also switches the asset to learn mode, but
   only until the next `apply`, which sets the mode from `[waf] mode` again. To
   stay in learn mode across applies, set it in the config.

   While you measure, run `python -m wafguard apply --no-checks`. Otherwise the
   cases that expect `403` report FAIL: the Muse cases while the rule is
   disabled, and the SQL injection case in learn mode. `apply` then exits with
   code 2. That is expected while you measure.

   We did not test whether a custom `drop` rule is enforced while the asset is
   in learn mode. Keeping the rule disabled while you measure is the safe choice.

2. **Collect traffic.** Let the header log run for long enough to see your normal
   visitors, monitors and integrations. The log is
   `/var/log/nginx/wafguard.log`, one JSON object per request with these fields:
   `t`, `src`, `req`, `status`, `host`, `ua`, `xff`, `cf_ip`, `cf_country`,
   `accept`, `lang`, `sec_ch_ua`, `sec_ch_ua_platform`, `sec_ch_ua_mobile`,
   `sec_fetch_site`, `sec_fetch_mode`, `sec_fetch_dest`, `referer`, `via`,
   `from`, `signature_agent`, `signature`.

   The log covers only requests for host names the asset protects. Requests
   for any other host name are refused with `421` by NGINX's default server and
   are not written to this log.

   wafguard does not rotate this log itself. The distribution's NGINX package
   usually installs a logrotate rule for `/var/log/nginx/*.log` that rotates it
   (often daily) and compresses older files (`wafguard.log.1`,
   `wafguard.log.2.gz`, ...). For a measuring period longer than a day, read
   all of them. The script below does.

3. **Count the matches.** On the host, as root:

   ```bash
   python3 - <<'EOF'
   import glob, gzip, json, re
   # Like the agent: match the whole value and ignore case.
   rx = re.compile(r'^\s*("Chromium";v="[0-9]+",\s*"Not[^"]*";v="[0-9]+"|"Not[^"]*";v="[0-9]+",\s*"Chromium";v="[0-9]+")\s*$', re.IGNORECASE)
   total = hits = bad = 0
   # The current log and its rotated copies (.1, .2.gz, ...).
   for path in sorted(glob.glob("/var/log/nginx/wafguard.log*")):
       opener = gzip.open if path.endswith(".gz") else open
       with opener(path, "rt", encoding="utf-8", errors="replace") as f:
           for line in f:
               try:
                   r = json.loads(line)
               except ValueError:
                   bad += 1
                   continue
               total += 1
               if rx.fullmatch(r.get("sec_ch_ua", "")):
                   hits += 1
                   print(r["t"], r["req"], r["ua"], r["sec_ch_ua"], sep=" | ")
   print(f"{hits} of {total} requests match the Muse rule ({bad} lines skipped: not JSON)")
   EOF
   ```

   If many lines are skipped, check the `log_format` in
   `wafguard/templates/install.sh`. A line that is not valid JSON is not
   counted.

   Look at who the matches are. If they include your own monitors or partners,
   narrow the drop rule so it does not match them, for example with an extra
   condition they do not meet. We did not test whether an `accept` rule wins
   over the `drop` rule for the same request. wafguard puts all rules in one
   exception behavior and sets no order. Before you rely on any exemption, add
   a `[[checks.cases]]` entry with the exempted client's headers and
   `expect = 200`.

4. **Enable and verify.** Set the rule to `enabled = true`. If you set
   `mode = "learn"` in `[waf]`, set it back to `"prevent"`. Then run
   `python -m wafguard apply`, without `--no-checks`, and check that the replay
   cases pass. `apply`
   waits until the agent runs the new policy and the running NGINX has the
   CloudGuard attachment loaded, and prints a warning if either does not happen
   in time. `python -m wafguard status` shows the agent's status, policy
   version and last-seen time. Then watch the CloudGuard WAF logs in the
   Infinity Portal for blocks you did not expect.

## The link fetcher (optional rule)

`browser.open` arrives as `facebookexternalhit`. Facebook, Instagram, Messenger
and WhatsApp use the same crawler to build link previews. `config/muse.toml`
includes a rule for it, but it is **disabled** by default:

```toml
[[rules]]
name = "Meta link fetcher (facebookexternalhit)"
enabled = false
action = "drop"
match = [
  { key = "headerName",  value = "user-agent" },
  { key = "headerValue", value = '.*(facebookexternalhit|meta-externalagent).*' },
]
```

The `.*` on both sides makes it a "contains" match, because the expression must
match the whole User-Agent. The crawler names are lowercase because the cloud stores
rule values in lowercase anyway. wafguard prints a warning for a `headerValue`
that does not start with `^` or `.*` and end with `$` or `.*`.

Enable it only if you accept losing link previews for your site in Meta's apps.
In this test the tool only fetched `/robots.txt`, so the page content was not
reached through it anyway.

## Outbound context: employees using Muse

This project protects a website from Muse (inbound). Stopping your own employees
from using Muse (outbound) is a different problem, handled by a network gateway,
not by a WAF. It is not part of this tool. For reference:

- The Application Control database of Check Point Quantum gateways includes an
  application named **"Muse (Meta AI Personal Agent)"**, category Artificial
  Intelligence (AI), risk Medium. Related entries are **"Meta AI"** and
  **"Muse Code"**.
- In a lab test, a rule with this application blocked access to `muse.ai` and
  related hosts by the TLS server name (SNI), without HTTPS Inspection, with
  "Categorize HTTPS websites" enabled. `facebook.com`, served from the same Meta
  address, stayed allowed.
- There is an older, unrelated application object named just **"Muse"** in the
  Games category. Pick the AI one.

Blocking employees' access to Muse does not stop Muse, running in Meta's cloud,
from visiting your website. Blocking Muse at your website does not stop your
employees from using it. They are separate controls.

## If Meta changes the fingerprint

If the replay checks still pass but Muse is no longer blocked, Meta has probably
changed the browser. To recapture:

1. Make sure `header_log = true` and `echo_path` is set, and run
   `python -m wafguard apply`.
2. Ask Muse to open the echo page with a new tag, for example
   `https://www.example.com/__wafguard/echo?t=muse-recheck-1`. The echo page
   shows a fixed set of the request headers, after the WAF let the request
   through. Muse may read them back to you. The JSON log has more fields.
3. Find the same tag in `/var/log/nginx/wafguard.log` and read the `ua`,
   `sec_ch_ua`, `sec_ch_ua_platform`, `signature_agent` and `signature` fields.
4. Compare them with the table above and with a real Chrome and Edge visit to
   the same page.
5. Update the `headerValue` regular expression in `[[rules]]`. It must match the
   whole header value, and case is ignored. Avoid uppercase escapes such as
   `\S` or `\D` (see [The detection signal](#the-detection-signal)). Add the
   new header set to
   `[[checks.cases]]` with `expect = 403`. Keep the Chrome, Edge and Firefox
   cases with `expect = 200`.
6. Run `python -m wafguard apply` and confirm all cases pass in the same run.

**Web Bot Auth.** If Meta starts signing agent requests (HTTP Message Signatures
with a `Signature-Agent` header), the header log will show it in the
`signature_agent` and `signature` fields. A rule on a declared header like that
is more stable than a browser fingerprint. Note that a WAF custom rule only
compares header values. It does not verify the signature. That is fine for a
block rule, since a client that fakes the header only gets itself blocked. Do
not use an unverified signature header to *allow* traffic.

## Disclaimer

This is a community project. It is not an official Check Point product, and it is
not endorsed or supported by Check Point. You need your own CloudGuard WAF
subscription. Use it at your own risk. The observations above describe one test
at one point in time. All trademarks belong to their owners.
