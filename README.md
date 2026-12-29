# CloudGuard WAF Autoprotect

Put Check Point CloudGuard WAF in front of any website using only a CloudGuard WAF API key and one TOML file.

> Community project. It is not an official Check Point product and Check Point does not endorse or support it. You need your own CloudGuard WAF subscription. See [Disclaimer](#disclaimer).

What you get:

- **One command, full setup.** `apply` installs NGINX and the CloudGuard WAF agent on a Linux host. It also creates the agent profile and the Web Application asset in your tenant, then publishes and enforces the policy.
- **Your own rules as code.** Each `[[rules]]` entry in the TOML file becomes a CloudGuard WAF custom rule. The default example blocks Meta's "Muse" AI agent.
- **Proof that it works.** After `apply`, wafguard replays the requests you list in `[[checks.cases]]` and prints PASS or FAIL for each one.
- **Clean removal.** `destroy` removes the rules, the asset, the profile (only if wafguard created it) and the host setup. It deletes only the asset that wafguard has local state for, unless you add `--adopt`. If a step fails, run `destroy` again; it continues where it stopped.

The tool is a small Python package (`wafguard`) that uses only the standard library.

## Contents

- [How it protects your internal site](#how-it-protects-your-internal-site)
- [Why the Muse example](#why-the-muse-example)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Protect your own site](#protect-your-own-site)
- [Configuration reference](#configuration-reference)
- [Commands](#commands)
- [Writing custom rules](#writing-custom-rules)
- [Troubleshooting and gotchas](#troubleshooting-and-gotchas)
- [Security notes](#security-notes)
- [What has been tested](#what-has-been-tested)
- [Limitations](#limitations)
- [Disclaimer](#disclaimer)
- [License](#license)

## How it protects your internal site

<p align="center"><img src="docs/architecture.svg" alt="Architecture: visitors and AI agents reach a public HTTPS URL. Requests pass NGINX with the CloudGuard WAF agent on a Linux host before they reach the internal site. Requests for host names the asset does not cover are refused with HTTP 421. The operator machine runs wafguard, which configures the tenant through the CloudGuard WAF API and prepares the host over SSH. Logs go to the Infinity Portal." width="100%"></p>

- **One way in.** Visitors reach the internal site (the `upstream`) only through NGINX on the WAF host. NGINX serves only the host names that the asset covers: the hosts in `[waf] urls` and the quick tunnel host. A default server answers every other host name with HTTP 421, so a request such as `http://<host address>:8080` never reaches the site uninspected. The CloudGuard WAF agent's NGINX attachment inspects each request before NGINX forwards it. It fails open for a few seconds after each NGINX reload (see [Security notes](#security-notes)).
- **Common attacks are stopped in prevent mode.** The "WEB APPLICATION BEST PRACTICE" practice uses machine learning to detect attacks such as SQL injection, cross-site scripting, command injection and path traversal. In `prevent` mode it blocks them. In `learn` mode (the default) it only logs them.
- **Specific clients are stopped.** Custom rules match request details such as headers, URLs or countries. Use them to stop clients that send no attack at all, such as an AI agent.
- **Everything is logged.** The asset uses the "Log Trigger", so events appear in the Infinity Portal.

wafguard adds no firewall filter rules. Its only iptables change is the optional NAT redirect (`redirect_from_port`), mirrored to ip6tables when possible. NGINX listens on IPv6 as well when the host has IPv6, so the mirror reaches the WAF. Make sure the upstream accepts traffic only from the WAF host. The demo upstream listens on `127.0.0.1` only.

What `apply` does, in order:

1. Uses the agent profile named `profile_name`, or creates an Embedded (Linux / NGINX) profile. A new profile is published right away, because the agent installer rejects the token of a profile that was never published.
2. Prepares the host over SSH, locally, or by writing a script for you to run:
   - installs NGINX (if missing) and, optionally, a small demo site. `apt` waits for the dpkg lock, which fresh Ubuntu machines often hold for unattended upgrades. When it installs NGINX, it removes the distribution's default site on port 80 (`/etc/nginx/sites-enabled/default` on Debian and Ubuntu). It also installs `curl` if it is missing;
   - on hosts with SELinux enabled, allows NGINX to connect to the upstream and labels its ports. It installs the `semanage` tools (`policycoreutils-python-utils`) for this if they are missing;
   - writes an NGINX reverse proxy on `listen_port` (default 8080) to your upstream, with an optional TLS listener, plus the default server that refuses unknown host names with 421. If `nginx -t` rejects the new configuration, the previous one is restored and `apply` stops with NGINX's reason;
   - optionally adds a JSON header log, a header echo page and an iptables port redirect;
   - installs the CloudGuard WAF nano-agent with Check Point's official installer, using the profile's registration token. An agent that is already registered to another profile is re-registered only if wafguard installed it or `reregister_agent = true`; otherwise `apply` stops. An installed agent that shows no profile at all is left as it is (see [Troubleshooting](#troubleshooting-and-gotchas));
   - optionally starts a Cloudflare quick tunnel that gives a public `https://<random>.trycloudflare.com` URL, and adds its host name to NGINX;
   - removes host features that you turned off since the last run (quick tunnel, demo site, port redirect).
3. Creates the Web Application asset with the practice and the log trigger, or updates the asset that wafguard manages: URLs, upstream, source identifier, mode, the profile link and, when `[waf] practice` changed, the practice (attached with the log trigger). An asset with the same name that wafguard has no local state for is refused unless you run `apply --adopt`.
4. Replaces the exception behavior that holds all enabled `[[rules]]`: it detaches and deletes the previous one, then creates and attaches a new one. A previous behavior that cannot be deleted stays detached and is kept in the state file, so `destroy` can remove it later.
5. Publishes and enforces the policy.
6. Waits until the agent has pulled the new policy (usually 1-2 minutes), then until the running NGINX has the attachment module loaded. It reloads NGINX at most once if the module is configured but not loaded. It warns if no agent is registered to the profile.
7. Runs the `[[checks.cases]]` replay checks.

`apply` is safe to run again. It updates what exists, creates what is missing and removes what you turned off.

Each step in detail: [docs/how-it-works.md](docs/how-it-works.md).

## Why the Muse example

Muse is Meta's personal AI agent. We tested it with a real Muse account in October 2026. Full details: [docs/muse-findings.md](docs/muse-findings.md).

- Muse has two web tools. `browser.open` arrives as Meta's declared crawler (User-Agent `facebookexternalhit/1.1`). In our test it fetched only `/robots.txt`, and Muse then reported a 403 that came from Meta's side, not from the site. `browser.browse` is a real live browser, driven by the agent.
- The live browser claims to be Chrome 155 on Linux. But its `Sec-CH-UA` header lists only the `Chromium` brand and a `Not(A:Brand` brand. A real Google Chrome also sends a `"Google Chrome"` brand.
- It sends no Web Bot Auth headers (`Signature`, `Signature-Agent`), no `From` and no `Via`. Nothing in the request says "I am an AI agent".
- Its egress address changed country between sessions: a Cloudflare address, then a Brazilian telecom network, then Colombia. Blocking by IP address, ASN or country is not a reliable control.
- Muse refused to browse a plain-HTTP site on port 8000. It browsed normally once the site used HTTPS on port 443. That is why the default example uses a quick tunnel.
- The Web Application Best Practice alone, in prevent mode, let Muse through. Its requests are ordinary page loads, not attacks.
- One custom rule on the `Sec-CH-UA` header blocked the real Muse live browser. Muse reported the CloudGuard WAF block page.

Replay results with the rule in place:

| Request | Result |
| --- | --- |
| Muse brand list (both brand orders) | 403 blocked |
| Google Chrome brands | 200 allowed |
| Microsoft Edge brands | 200 allowed |
| Firefox (sends no client hints) | 200 allowed |

Caveats:

- This is a fingerprint, not an identity. Meta can change it at any time.
- It also matches any browser that sends only the Chromium brand: plain Chromium builds, some forks, and Playwright or Puppeteer with their default Chromium.
- Browsers send client hints only over HTTPS. The rule does nothing on a plain-HTTP site.
- Measure how many of your real visitors match before you drop traffic on a production site.

Stopping your own staff from using Muse is a different, outbound problem and is not part of this tool. Check Point Quantum gateways' Application Control database includes an application named "Muse (Meta AI Personal Agent)" for that.

## Requirements

On the machine where you run wafguard (Windows, macOS or Linux):

- Python 3.11 or newer. Python 3.10 also works after `pip install tomli`. There is nothing else to install.
- The OpenSSH client (`ssh`) on the PATH, for `target = "ssh"`. wafguard runs SSH with `BatchMode=yes`, so use key-based login. Password prompts are not possible.
- HTTPS access to the Infinity Portal API (the host in your Authentication URL).

In Check Point Infinity Portal:

- A CloudGuard WAF tenant (your own subscription).
- An API key for the **CloudGuard WAF** service with the **Admin** role.

The Linux host that will run NGINX and the agent:

- A systemd-based Linux with `apt`, `dnf` or `yum`. Tested end to end on Ubuntu 22.04 only (see [What has been tested](#what-has-been-tested)).
- Root login, or a user with passwordless sudo.
- Outbound HTTP or HTTPS to your package mirrors (Ubuntu's default mirrors use plain HTTP).
- Outbound HTTPS to `sc1.checkpoint.com` (agent installer) and to the CloudGuard WAF cloud services the agent connects to.
- For the quick tunnel: outbound HTTPS to `github.com` and its release download host (`*.githubusercontent.com`) for the cloudflared download, HTTPS to `api.trycloudflare.com`, and outbound TCP and UDP port 7844 to Cloudflare's network. If only port 443 is open, the tunnel URL can appear while the tunnel serves no traffic. With `[checks] run_from = "host"` (the default), the host must also resolve and reach its own public URL: for the tunnel, outbound HTTPS to `<random>.trycloudflare.com`.
- For the demo site: `python3`.
- For the port redirect: `iptables` (and `ip6tables` for the IPv6 mirror).
- For an `https://` upstream with `upstream_tls_verify = true`: the system CA bundle (`ca-certificates`).

## Quick start

This builds the default Muse demo. It needs no domain and no site of your own.

1. Clone the repository and stay in its root folder. Run every command from there, because `.env` and the `.wafguard/` state folder are relative to the current folder.

   ```bash
   git clone https://github.com/<owner>/cloudguard-waf-autoprotect.git
   cd cloudguard-waf-autoprotect
   ```

2. Create `.env` from `.env.example`:

   ```bash
   python -m wafguard init
   ```

   Use `python3` instead of `python` if that is how Python is called on your system.

3. Create the API key in the Infinity Portal:
   1. Go to **Global Settings > API Keys > New**.
   2. Set **Service** to **CloudGuard WAF** and **Role** to **Admin**.
   3. Copy the three values shown when the key is created into `.env`:

   ```bash
   CPWAF_CLIENT_ID=<Client ID>
   CPWAF_ACCESS_KEY=<Secret Key>
   CPWAF_AUTH_URL=<Authentication URL>
   ```

   Environment variables with the same names override the file.

4. Edit `config/muse.toml` and point `[host] ssh` at your Linux host. It can be `user@host` or an alias from your `~/.ssh/config`:

   ```toml
   [host]
   ssh = "root@waf-demo.example.com"
   ```

   Connect once by hand. This accepts the host key and confirms that key login works. wafguard runs SSH with `BatchMode=yes`, so it cannot answer the host key prompt itself:

   ```bash
   ssh root@waf-demo.example.com true
   ```

5. Check the API key, the config and SSH access:

   ```bash
   python -m wafguard check -c config/muse.toml
   ```

   ```text
   [ok] API key accepted by <host of your Authentication URL> (GraphQL path /app/waf/graphql/V1)
   [ok] config config/muse.toml is valid (2 rule(s), 6 check(s))
   [ok] host reachable with root rights: uid=0 os=Ubuntu 22.04 LTS
   ```

6. Build everything. `config/muse.toml` is the default config, so `-c` is optional:

   ```bash
   python -m wafguard apply
   ```

   Abbreviated example output of a first run:

   ```text
   wafguard 0.1.0 applying config/muse.toml
   [ok] created profile 'wafguard-linux-nginx' (Linux / NGINX agent)
   [ok] published the new profile so agents can register
   [..] preparing host root@waf-demo.example.com (NGINX, CloudGuard WAF agent, Cloudflare quick tunnel)
   [ok] host ready: nginx listening on 8080, agent installed, attachment pending (arrives with the first policy)
   [ok] public HTTPS URL (Cloudflare quick tunnel): https://<random-words>.trycloudflare.com
   [ok] created asset 'wafguard-muse-demo' (3 URL(s), practice 'WEB APPLICATION BEST PRACTICE', mode prevent)
   [ok] 1 custom rule(s) attached: Muse live browser: Chrome UA with Chromium-only client hints -> drop
   [..] publishing and enforcing policy
   [ok] policy enforced in the cloud
   [..] waiting for the agent to pull the new policy (usually 1-2 minutes)
   [ok] agent is running policy version <n>
   [ok] NGINX attachment loaded (traffic is inspected)

   Protected site: https://<random-words>.trycloudflare.com
   Header echo (through the WAF): https://<random-words>.trycloudflare.com/__wafguard/echo
   [checks] settling 20s before testing
   [checks] base URL https://<random-words>.trycloudflare.com (requests sent from: host)
     PASS  Muse live browser headers are blocked: expected 403, got 403
     PASS  Muse headers, brands in the other order, are blocked: expected 403, got 403
     PASS  Real Google Chrome is allowed: expected 200, got 200
     PASS  Microsoft Edge is allowed: expected 200, got 200
     PASS  Firefox (no client hints) is allowed: expected 200, got 200
     PASS  SQL injection / XSS probe is blocked by the best practice: expected 403, got 403
   ```

   If a case does not match yet, wafguard prints `[checks] N case(s) not as expected yet, retrying in 30s` and runs all cases again. The checks pass only when every case matches in the same attempt. `apply` exits with code 2 when a check still fails.

   Open the protected site in your browser. Open the header echo page to see the main headers your browser sends (User-Agent, client hints and a few others). Then ask Muse to browse the site.

7. Look at the current state, or run the checks again:

   ```bash
   python -m wafguard status
   python -m wafguard test
   ```

8. Remove everything when you are done:

   ```bash
   python -m wafguard destroy
   ```

   `destroy` asks `[y/N]` before it removes anything. Add `--yes` to skip the question. In scripts or CI, always pass `--yes`: when standard input has no answer to read (for example in CI or under `nohup`), `destroy` treats it as "no" and cancels.

## Protect your own site

Start from [`config/examples/protect-my-site.toml`](config/examples/protect-my-site.toml). It puts NGINX and the WAF agent in front of an existing application and adds no custom rules.

```toml
[waf]
asset_name = "shop-example-com"
mode = "learn"
source_identifier = "source-ip"
urls = ["https://shop.example.com"]

[host]
target = "ssh"
ssh = "root@waf01.example.com"
listen_port = 8080
upstream = "http://app.internal.example.com:8080"
header_log = false
tls_cert = "/etc/ssl/certs/shop.example.com.pem"
tls_key  = "/etc/ssl/private/shop.example.com.key"
tls_port = 443

[expose]
cloudflare_quick_tunnel = false

[checks]
run_from = "local"
```

Walk-through:

- **`asset_name`**: use a name that does not exist yet in your tenant. If an asset with this name exists and this machine has no wafguard state for it, `apply` stops. `apply --adopt` takes the existing asset over: it replaces the asset's URL list, upstream, source identifier, mode and wafguard rules, links the profile, and `destroy` then deletes it. If `[waf] practice` is not attached to the asset, wafguard attaches it (with `log_trigger`). It leaves the asset's other practices in place. The state lives in `.wafguard/` in the folder you run from, so running from another machine or folder also needs `--adopt`.
- **`urls`**: the public URLs visitors use. Point the DNS name at the WAF host, or at a load balancer that forwards to it. Their host names become NGINX's `server_name` list; other host names get 421. wafguard also registers internal forms of each URL (see [the agent matches the URL as NGINX receives it](#troubleshooting-and-gotchas)).
- **`upstream`**: your application server, as `scheme://host[:port]` without a path. NGINX forwards allowed requests to it. Firewall it so that only the WAF host can reach it.
- **`upstream_host_header`**: keep `"preserve"` to pass the visitor's `Host` header. Use `"upstream"` for a remote origin that expects its own host name.
- **HTTPS upstream**: NGINX sends SNI with the upstream's host name and, with `upstream_tls_verify = true` (the default), verifies the upstream certificate against the host's system CA bundle. Set `upstream_tls_verify = false` for a self-signed certificate or a private CA that the host does not trust.
- **TLS**: `tls_cert` and `tls_key` are absolute file paths on the host. Set both or neither. NGINX then also listens with TLS on `tls_port`. The plain listener on `listen_port` stays, for a load balancer that terminates TLS.
- **Learn, then prevent**: start with `mode = "learn"`. Review the events in the Infinity Portal. Then switch:

  ```bash
  python -m wafguard mode prevent -c config/examples/protect-my-site.toml
  ```

  Also set `mode = "prevent"` in the file. The next `apply` sets the mode from the file again.
- **Behind a CDN or load balancer**: set `source_identifier = "x-forwarded-for"` so the WAF sees the visitor's address, not the proxy's.
- **Port taken by the application**: if the application itself uses the public port on the same host, move it to another port and point `upstream` at it. For a non-TLS port you can use `redirect_from_port` instead (an iptables redirect to `listen_port`). The redirect is not persistent across reboots: run `apply` again after a reboot, or save the rule with your distribution's firewall tool.
- **Checks**: `run_from = "local"` sends the replay requests from your machine through the public URL. The example uses it because a host behind a load balancer or NAT often cannot reach its own public name. Add more `[[checks.cases]]` for pages that must keep working. The example's SQL injection case expects 403, so it fails while `mode = "learn"` (learn mode does not block). `apply` then retries, prints FAIL and exits with code 2. This is expected. Use `apply --no-checks` until you switch to prevent mode, then run `test`.
- **Custom rules**: copy rules from [`config/examples/ai-crawlers.toml`](config/examples/ai-crawlers.toml). It blocks AI crawlers that declare themselves in the User-Agent (GPTBot, ClaudeBot, PerplexityBot and others) and adds the Muse fingerprint rule.

### When wafguard cannot reach the host over SSH

Set `target = "script"`. wafguard then writes the host script for you to run, and handles only the tenant side.

1. Copy `config/examples/protect-my-site.toml` to `config/my-site.toml`, edit it for your site, and set `target = "script"` in `[host]`.
2. Run `apply`. It creates the profile (and publishes it if it is new) and writes `.wafguard/install-<config name>.sh`. When `[waf] urls` is set, it also configures the asset and rules, publishes and enforces (it waits up to 3 minutes for the enforce task). It skips the wait for the agent and the checks. With the quick tunnel on and no `urls`, `apply` stops after it writes the script, prints `[!!] no public URL known yet` and exits with code 1. This is expected.

   ```bash
   python -m wafguard apply -c config/my-site.toml
   ```

3. Write the agent registration token to a file. A new file is created readable by the owner only (on Windows, restrict access yourself) and ends with an LF line ending. Use a new file name: an existing file is overwritten and keeps its current permissions. The folder must already exist. `*.token` files are git-ignored.

   ```bash
   python -m wafguard token -c config/my-site.toml --out agent.token
   ```

4. Copy the script and the token file to the host. Run the script as root with the token in `WAFGUARD_TOKEN`, then delete the token file:

   ```bash
   sudo -i
   export WAFGUARD_TOKEN="$(cat /path/to/agent.token)"
   bash /path/to/install-my-site.sh
   unset WAFGUARD_TOKEN; rm -f /path/to/agent.token
   ```

5. If you enabled the quick tunnel, the script prints `WAFGUARD_TUNNEL_URL=...`. Add that URL to `[waf] urls` and run `apply` again, so the asset knows the URL.
6. Run the checks from your machine with `python -m wafguard test -c config/my-site.toml`.

With `target = "script"`, `destroy` does not touch the host and writes no removal script. Undo the host changes yourself, as root:

- Stop, disable and delete the `wafguard-tunnel` and `wafguard-demo` systemd units (`/etc/systemd/system/wafguard-*.service`), then run `systemctl daemon-reload`.
- Delete the `nat` `PREROUTING` rules with the comment `wafguard`, in both `iptables` and `ip6tables`.
- Delete `/etc/nginx/conf.d/wafguard.conf` and reload NGINX.
- To remove the agent: run `/etc/cp/scripts/cp-agent-uninstall.sh`, then delete the `ngx_cp_attachment_module` `load_module` line from `/etc/nginx/nginx.conf` or `/etc/nginx/modules-enabled/`, so NGINX still starts.
- Remove the `cloudflared` and `nginx` packages if you no longer need them.
- Delete `/opt/wafguard`.

[`wafguard/templates/uninstall.sh`](wafguard/templates/uninstall.sh) contains these steps. It expects `WG_REMOVE_PACKAGES` to be set: `1` also removes the packages that wafguard installed (it knows them from marker files in `/opt/wafguard`), `0` keeps them.

## Configuration reference

Defaults come from `DEFAULTS` in [`wafguard/config.py`](wafguard/config.py). A key you leave out takes its default. Unknown keys are ignored without a warning, so check the spelling. Keys use underscores (`listen_port`, not `listen-port`).

wafguard validates the config before it changes anything, and an invalid value stops it with an error. This covers the values that end up in the NGINX configuration or in iptables commands (ports 1-65535, `upstream`, the host names in `[waf] urls`, `tls_cert`, `tls_key`, `echo_path`, `redirect_interface`, `redirect_exclude_cidr`), the true/false keys (`upstream_tls_verify`, `reregister_agent`, `demo_upstream`, `header_log`, `remove_packages_on_destroy`, `cloudflare_quick_tunnel` and each rule's `enabled`), the numbers (`max_agents`, the `[checks]` numbers and each case's `expect`), `[waf] urls` (scheme and host only, no path), and `source_identifier`. Write true/false and numbers without quotes: `enabled = "false"` is rejected rather than read as true.

### `[waf]`

| Key | Default | Meaning |
| --- | --- | --- |
| `asset_name` | (required) | Name of the Web Application asset in your tenant. Also names the state file and the rules behavior. Use a name that does not exist yet: an existing asset with this name is used only with `apply --adopt`. |
| `profile_name` | `"wafguard-linux-nginx"` | Agent profile. If a profile with this name already exists, wafguard uses it (no duplicate) and does not delete it on `destroy` unless you add `--delete-profile`. Otherwise wafguard creates an Embedded profile, publishes it, and deletes it on `destroy`. |
| `practice` | `"WEB APPLICATION BEST PRACTICE"` | Practice attached to the asset. Name match ignores case. If you change it later, `apply` attaches the new practice and removes the one wafguard attached before. |
| `log_trigger` | `"Log Trigger"` | Log trigger attached together with the practice. Name match ignores case. Used when wafguard creates the asset or attaches a practice. Changing only `log_trigger` later has no effect on an existing asset. |
| `mode` | `"learn"` | `learn`, `detect` (same as learn) or `prevent`. Set on every `apply`. |
| `source_identifier` | `"source-ip"` | How the WAF identifies a client: `source-ip`, `x-forwarded-for`, `header:<name>` or `cookie:<name>`. Other values are rejected. |
| `urls` | `[]` | Public URLs of the site, for example `["https://shop.example.com"]`. Their host names are the only ones NGINX serves (plus the quick tunnel host). Required unless the quick tunnel is on. |
| `max_agents` | `2` | Maximum number of agents for a profile that wafguard creates. |

Run `destroy` before you change `asset_name` or `profile_name`. Otherwise the old asset or profile is left in the tenant and wafguard no longer tracks it. A new `asset_name` starts with an empty state file, so the next `apply` creates a second asset. A new `profile_name` makes wafguard create (or use) another profile, and the asset stays linked to the old profile as well.

### `[host]`

| Key | Default | Meaning |
| --- | --- | --- |
| `target` | `"ssh"` | `ssh` (run on the host over SSH), `local` (run on this Linux machine) or `script` (write a script to run yourself). `local` works only on Linux; on Windows wafguard stops with an error. |
| `ssh` | `""` | `user@host` or an alias from your SSH config. Required when `target = "ssh"`. |
| `ssh_args` | `[]` | Extra SSH options, for example `["-i", "~/.ssh/id_ed25519"]`. |
| `sudo` | `"auto"` | `"auto"`, `true` or `false`. `auto`: no sudo for `root@...`; `sudo -n` for `user@host`; for an alias, root if the login is root, otherwise `sudo -n`. With `target = "local"`: `sudo -n` unless wafguard runs as root. |
| `listen_port` | `8080` | Plain-HTTP port NGINX (and the WAF) listen on, on all IPv4 addresses and, when the host has IPv6, all IPv6 addresses. Requests for host names the asset does not cover get 421. |
| `upstream` | `"http://127.0.0.1:8000"` | The site being protected, as `scheme://host[:port]`. A path, query or user name is rejected. NGINX proxies allowed requests to it. |
| `upstream_host_header` | `"preserve"` | `preserve` passes the visitor's `Host`. `upstream` sends the upstream's host name. |
| `upstream_tls_verify` | `true` | For an `https://` upstream, verify its certificate against the system CA bundle (`proxy_ssl_verify`). `false` turns verification off. If the host has no CA bundle at the usual paths, verification is not configured and `apply` prints a warning. No effect on an `http://` upstream. |
| `demo_upstream` | `false` | Start a small demo site on the upstream port (`python3 -m http.server` on `127.0.0.1`). Needs `upstream = "http://127.0.0.1:<port>"` (or `localhost`). |
| `header_log` | `true` | Write a JSON access log with a fixed set of request fields (client address, request line, host, User-Agent, client hints, `X-Forwarded-For` and others) to `/var/log/nginx/wafguard.log`. |
| `echo_path` | `""` | Path of a page that returns selected request headers as text, through the WAF: `User-Agent`, `Accept`, `Accept-Language`, `Sec-CH-UA`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Mobile`, `Sec-Fetch-Mode`, `X-Forwarded-For` and `Signature-Agent`. `""` turns it off. |
| `echo_port` | `18081` | Local port (`127.0.0.1`) of the second NGINX server behind the echo page. |
| `tls_cert` | `""` | Absolute path on the host to the TLS certificate (letters, digits and `. _ / + -` only). Set together with `tls_key`. |
| `tls_key` | `""` | Absolute path on the host to the TLS private key. Same rules as `tls_cert`. |
| `tls_port` | `443` | TLS listener port, used when `tls_cert` is set. |
| `redirect_from_port` | `0` | Redirect this TCP port to `listen_port` with an iptables NAT rule, mirrored to ip6tables when possible (NGINX also listens on IPv6 when the host has it). Rebuilt on every `apply`; not persistent across reboots. `0` turns it off. |
| `redirect_interface` | `""` | Apply the redirect only to traffic arriving on this interface, for example `eth0`. |
| `redirect_exclude_cidr` | `""` | Do not redirect traffic from sources in this IPv4 address or CIDR. When set, IPv6 traffic is not redirected at all (a warning is printed). |
| `reregister_agent` | `false` | When the host's agent is registered to another profile: `true` uninstalls it and registers it to `profile_name`. With `false`, `apply` stops, unless wafguard installed that agent itself. |
| `remove_packages_on_destroy` | `true` | On `destroy`, remove NGINX, the agent and cloudflared, but only those that wafguard installed (an agent that wafguard re-registered counts as installed by wafguard). |

### `[expose]`

| Key | Default | Meaning |
| --- | --- | --- |
| `cloudflare_quick_tunnel` | `false` | Run a Cloudflare quick tunnel to `listen_port`. Gives a public `https://<random>.trycloudflare.com` URL with a trusted certificate on port 443, without a domain. For testing only. The URL changes when the tunnel restarts. Setting it back to `false` removes the tunnel service on the next `apply` (the cloudflared package stays until `destroy`). |
| `tunnel_metrics_port` | `20241` | Local port (`127.0.0.1`) of cloudflared's metrics server. wafguard reads the tunnel URL from its `/quicktunnel` endpoint and falls back to the journal of the current tunnel run. Change it if another service uses this port. |

### `[[rules]]`

One table per custom rule. All enabled rules go into one exception behavior named `wafguard rules: <asset_name>`.

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | (required) | Unique rule name. |
| `enabled` | `true` | `false` keeps the rule in the file but does not deploy it. |
| `action` | `"drop"` | `drop`, `accept`, `skip` or `suppressLog`. |
| `logic` | `"and"` | How the conditions combine: `and` or `or`. |
| `comment` | the rule name | Comment on the rule in the tenant (first 250 characters). |
| `match` | (required) | List of conditions: `{ key = "...", op = "...", value = ... }`. |

Each condition in `match`:

| Field | Default | Meaning |
| --- | --- | --- |
| `key` | (required) | One of the match keys in [Writing custom rules](#writing-custom-rules). |
| `op` | `"equals"` | `equals`, `not-equals`, `in`, `not-in` or `exist`. |
| `value` | (required) | A string or a list of strings. |

### `[checks]`

| Key | Default | Meaning |
| --- | --- | --- |
| `run_from` | `"host"` | `host` sends the requests with `curl` from the WAF host through the public URL. `local` sends them from this machine. With `target = "script"` they always run locally. With `host`, the host must resolve and reach the public URL (for the tunnel: outbound HTTPS to `<random>.trycloudflare.com`). If it cannot, for example behind NAT without hairpinning, every case shows `no response`; use `local`. |
| `settle_seconds` | `20` | Wait before the first attempt in `apply`. `test` does not wait. |
| `retries` | `3` | Extra attempts when a case does not match. Every attempt runs all cases again. |
| `retry_delay_seconds` | `30` | Wait between attempts. |
| `cases` | `[]` | The `[[checks.cases]]` list. |

### `[[checks.cases]]`

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | `"case N"` | Label in the output. |
| `path` | `"/"` | Path and query appended to the base URL. |
| `method` | `"GET"` | HTTP method. |
| `headers` | `{}` | Request headers, for example `{ "User-Agent" = "...", "Sec-CH-UA" = '...' }`. |
| `expect` | (required) | Expected HTTP status, for example `200` or `403`. |

The checks pass only when every case matches in the same attempt. Every check adds `Cache-Control: no-cache`. A check without a `User-Agent` header sends `Mozilla/5.0 (wafguard check)` so it does not look like curl or Python. Host and local checks both do not follow redirects, so a redirect counts as its 3xx status. A host check reports the status that curl received even when curl exits with an error. A request with no HTTP response at all shows as `no response`.

The base URL is the quick tunnel URL when the tunnel is on and its URL is known, otherwise the first entry in `[waf] urls`. One exception in `apply`: when the tunnel is on but no tunnel URL is known, it tests the last entry in `[waf] urls`. If `apply` did not find the tunnel URL in this run, it keeps the URL from the last run, registers it in the asset and tests it, although NGINX no longer serves that host. Run `apply` again before you trust the checks.

## Commands

Run from the repository root. `-c` defaults to `config/muse.toml`, except for `check`, which checks only the API key when you leave `-c` out.

| Command | What it does |
| --- | --- |
| `python -m wafguard init` | Creates `.env` from `.env.example` (owner read/write only where the OS supports it). Leaves an existing `.env` alone. |
| `python -m wafguard check [-c CONFIG]` | Logs in with the API key. With `-c`, also validates the config, prints rule warnings and checks root access to the host. |
| `python -m wafguard apply [-c CONFIG] [--no-checks] [--adopt]` | Builds or updates everything, then runs the checks. `--no-checks` skips them. `--adopt` takes over an existing asset with the same name that wafguard has no state for. |
| `python -m wafguard test [-c CONFIG]` | Runs the checks again. |
| `python -m wafguard status [-c CONFIG]` | Shows the asset (practice and mode, URLs, behaviors, source identifier), the agents registered to the profile (status, policy version, last seen in UTC), the agent's `Status`, `Policy version`, `Last policy update` and `Registration status` lines from `cpnano -s`, NGINX and tunnel service state, and the tunnel URL. |
| `python -m wafguard mode MODE [-c CONFIG]` | Sets the asset to `learn` or `prevent`, publishes, enforces and waits for the agent. |
| `python -m wafguard token --out FILE [-c CONFIG]` | Writes the agent registration token to `FILE` (LF line ending), for `target = "script"`. A new file gets owner-only permissions on Linux and macOS; an existing file keeps its current permissions, so use a new name. The folder must exist. Run `apply` first. |
| `python -m wafguard destroy [-c CONFIG] [--yes] [--keep-host] [--delete-profile] [--adopt]` | Removes the rules behavior, the asset and the profile if wafguard created it. Publishes, then cleans the host. |

`destroy` options:

- `--yes`: do not ask for confirmation. Always pass it in scripts or CI.
- `--keep-host`: leave NGINX, the agent and the tunnel on the host.
- `--delete-profile`: also delete a profile that wafguard did not create.
- `--adopt`: also delete an asset with this name that wafguard has no state for. Without it, such an asset is left alone.

How `destroy` handles errors and the profile:

- It saves the state file after each step. If a cloud object cannot be removed, it reports it, still cleans the host, keeps the state file and exits with code 1.
- Run it again to finish. An object that is already gone is confirmed with a lookup and then skipped.
- When it deletes the profile, it publishes the removals, deletes the profile and publishes again.
- When the profile stays (wafguard did not create it), it publishes and enforces, so the agents of that profile drop the removed asset and rules.

Global options go before the command:

- `--env FILE`: read the API key from another file (default `.env`). Example: `python -m wafguard --env ../secrets/waf-prod.env status`. Only `.env` is git-ignored, so keep other key files outside the repository.
- `--version`: print the version.

Exit codes: `0` success, `1` error (also when `destroy` could not remove a cloud object, and when you cancel `destroy` at the `[y/N]` question), `2` at least one check failed, `130` interrupted. Invalid command-line arguments also return `2`.

## Writing custom rules

A rule is a list of conditions, combined with `and` or `or`, and one action.

Match keys (friendly aliases such as `host`, `uri`, `source-ip`, `header-name` or `header_name` also work):

| Key | Matches |
| --- | --- |
| `hostName` | The host name of the request. |
| `url` | The request URL path. |
| `sourceIP` | The client address. |
| `sourceIdentifier` | The client value from the asset's source identifier. |
| `countryCode`, `countryName` | The client's country. |
| `headerName`, `headerValue` | A request header name and its value. |
| `paramName`, `paramValue`, `paramLocation` | A request parameter. |
| `indicator` | An attack indicator. |
| `protectionName` | A WAF protection. |

The CloudGuard WAF documentation marks the values of `hostName`, `sourceIdentifier`, `headerName`, `headerValue` and `indicator` as regular expressions. The Muse rule relies on this for `headerValue`.

Two details, verified on a live agent:

- **A `headerValue` regex must match the whole header value.** `gptbot` alone does not match `Mozilla/5.0 ... GPTBot/1.2`. For a "contains" match, write `.*(gptbot).*`. `check` and `apply` print a warning for a `headerValue` unless it starts with `^` or `.*` and ends with `$` or `.*`.
- **The cloud stores rule values in lowercase.** Matching is therefore effectively case-insensitive, and `(?i)` is not needed. The Muse rule keeps `Chromium` capitalized and still matches; the AI crawler rule is written in lowercase.

Actions:

| Action | Effect |
| --- | --- |
| `drop` | Block the request. The client gets the CloudGuard WAF block page (HTTP 403). |
| `accept` | Allow the request. |
| `skip` | Skip inspection for the matching traffic. |
| `suppressLog` | Do not log the matching traffic. |

See the CloudGuard WAF documentation for the exact behavior of each key and action.

Example: one header, tested by name and value. Pair `headerName` with `headerValue` and `logic = "and"`:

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

Example: a "contains" match on the User-Agent, from [`config/examples/ai-crawlers.toml`](config/examples/ai-crawlers.toml) (shortened):

```toml
[[rules]]
name = "Declared AI crawlers and agents"
action = "drop"
match = [
  { key = "headerName",  value = "user-agent" },
  { key = "headerValue", value = '.*(gptbot|claudebot|perplexitybot|ccbot).*' },
]
```

Regex tips:

- Write regular expressions in TOML literal strings (`'...'`). Backslashes then stay as they are.
- Match the whole value: anchor with `^` and `$` for an exact shape, or wrap the words in `.*( ... ).*` for "contains".
- Avoid uppercase escapes. Because the cloud lowercases the whole value, `\S`, `\D` or `\W` would turn into `\s`, `\d` or `\w`. Use a class such as `[^\s]` or `[^0-9]` instead.
- Allow for brand order and extra spaces. Browsers shuffle the order of `Sec-CH-UA` brands.
- Use lowercase header names, as the examples do.
- Remember that client hints (`Sec-CH-UA*`) arrive only over HTTPS.

Test before you block:

1. Add `[[checks.cases]]` for traffic that must be blocked (`expect = 403`) **and** for traffic that must pass (`expect = 200`). Include real browsers that look similar.
2. Run `apply` on a test asset (the quick tunnel is fine) and make sure every case passes.
3. On a production site, start in learn mode. With `header_log = true`, count how many real visitors your regex would hit before you deploy a `drop` rule. For example, on the host (whole-value, case-insensitive, like the WAF):

   ```bash
   sudo python3 - <<'PY'
   import json, re
   rx = re.compile(r'^\s*("Chromium";v="[0-9]+",\s*"Not[^"]*";v="[0-9]+"|"Not[^"]*";v="[0-9]+",\s*"Chromium";v="[0-9]+")\s*$', re.IGNORECASE)
   hits = total = 0
   for line in open("/var/log/nginx/wafguard.log"):
       total += 1
       hits += bool(rx.fullmatch(json.loads(line).get("sec_ch_ua", "")))
   print(f"{hits} of {total} requests match")
   PY
   ```

   Python's `re` module is close to, but not the same as, the WAF's regex engine. Confirm the final rule with checks.

4. Use `enabled = false` to keep a rule in the file without deploying it.

`apply` deletes and recreates the rules behavior every time. Do not edit the `wafguard rules: <asset_name>` behavior in the Infinity Portal; your changes will be lost. Edit the TOML file instead.

## Troubleshooting and gotchas

**Setup and access**

- `no WAF GraphQL endpoint accepted the token`: the API key was not created for the CloudGuard WAF service. Create a new key with Service = CloudGuard WAF.
- `authentication failed`: check the three values in `.env`. `CPWAF_AUTH_URL` must be the `https://` Authentication URL shown with the key.
- `cannot reach ...` or `request to ... failed`: a network, DNS, TLS or timeout problem between your machine and the Infinity Portal API.
- `practice '...' not found` or `log trigger '...' not found`: the name in `[waf]` must exist in your tenant.
- `an asset named '...' already exists and this machine has no wafguard state for it`: choose another `asset_name`, or run `apply --adopt` to let wafguard manage that asset.
- `[!!] host check failed or not root`: wafguard needs root on the host, or passwordless sudo (`sudo -n`). SSH runs with `BatchMode=yes`, so it must log in with a key.
- `[!!] host check failed or not root: no answer`: the host returned nothing. SSH itself may have failed (unknown host key, DNS, key not accepted), or `sudo -n` asked for a password. wafguard does not show SSH's error message. Run the same login by hand to see why, for example `ssh root@waf-demo.example.com true`.
- `nginx rejected the generated configuration (previous state restored): ...`: the text after the colon is NGINX's own reason, for example a `tls_cert` or `tls_key` that does not exist on the host. The previous wafguard site configuration is back in place.
- Agent installer failed: read `/opt/wafguard/agent-install.log` on the host. `Unauthorized token` (error 102-003) usually means the profile was never published. wafguard publishes the profiles it creates; if you created the profile yourself, publish it before `apply`.
- `the CloudGuard agent on this host is registered to another profile`: the host already had an agent that wafguard did not install. Set `[host] reregister_agent = true` to uninstall it and register it to `profile_name`. The host then stops serving the other profile.
- `[!!] no agent is registered to profile '...'`: no agent has joined the profile. If the host's agent belongs to another profile, see the previous item. If `cpnano -s` on the host shows no profile, the agent is installed but not registered, and wafguard leaves it as it is (also with `reregister_agent = true`). Uninstall it with `/etc/cp/scripts/cp-agent-uninstall.sh` and run `apply` again.

**Policy timing**

- The agent pulls policy on its own schedule, 1-2 minutes after the enforce. `apply` and `mode` wait up to 3 minutes for the enforce task, then up to 6 minutes for the agent to pull the policy, then up to 5 minutes for the NGINX attachment. If you see `[!!] the agent has not picked up the policy yet`, wait and run `test` again.
- `[!!] the NGINX attachment is not loaded yet`: traffic passes uninspected until it is. On a new host the attachment module arrives with the first policy, and the agent adds it to `nginx.conf`. wafguard checks that the running NGINX has the module mapped in memory (`/proc/<pid>/maps`). If the module is configured but still not loaded after a minute, wafguard reloads NGINX once. Run `status` and `test` again after a few minutes.
- The attachment fails open for a few seconds after every NGINX reload, while it registers again. That is why `apply` waits `settle_seconds` and retries.
- On the host, `cpnano -s` shows the agent status and policy version. `status` prints the relevant lines.

**URLs and traffic**

- The agent matches the asset URL as NGINX receives it (scheme, host, local port), not the public HTTPS URL. So for each public URL wafguard also registers `http://<host>` and `http://<host>:<listen_port>`, plus `https://<host>` when TLS is set (and `https://<host>:<tls_port>` when that port is not 443).
- HTTP 421 (Misdirected Request): the request's host name is not one of the asset's host names. Add the host name to `[waf] urls` and run `apply` again. A request to the host's IP address gets 421 by design, unless that address is in `[waf] urls`.
- `server_names_hash_bucket_size`: long host names, such as quick tunnel names, need a bigger NGINX hash bucket. wafguard adds `server_names_hash_bucket_size 128;` unless `nginx.conf` or another file in `conf.d` already sets it.
- Content that NGINX answers itself in the rewrite phase (the `return` directive) is not inspected by the attachment. That is why the echo page is proxied through a second local NGINX server instead of using `return`. The 421 default server uses `return`, which is fine because it never forwards anything.
- Behind a proxy, CDN or the quick tunnel, set `source_identifier = "x-forwarded-for"`. Otherwise every client looks like the proxy.
- We saw repeated attack probes from one source address blocked at first and allowed later, while other sources stayed blocked, with no exception configured. This is likely the WAF's per-source learning. Test from a fresh source. The checks run from the host by default.
- Muse refused plain HTTP on a non-standard port. Use HTTPS on port 443 (the quick tunnel or a TLS certificate).

**Quick tunnel**

- The URL changes when the tunnel restarts, for example after a reboot. Until you run `apply` again, the new URL gets 421, because NGINX and the asset still know only the old one. `apply` reads the new URL and updates both.
- `tunnel URL not found yet`: wafguard reads the URL from `http://127.0.0.1:<tunnel_metrics_port>/quicktunnel` on the host, then from the journal of the current tunnel run. Run `journalctl -u wafguard-tunnel` on the host. If another service uses port 20241, set `[expose] tunnel_metrics_port`. After this warning, NGINX does not serve the tunnel host, and `apply` registers and tests the URL saved from the last run, if there is one. Run `apply` again.
- `apply` reloads NGINX only when its site file changes. While the tunnel keeps its URL, a new `apply` writes the same file and does not reload. On the first run, and after the URL has changed, NGINX is reloaded once more when the new URL is read. Until then, tunnel requests get 421. Each reload opens a short fail-open window.

**API notes (for contributors)**

More detail: [docs/api-notes.md](docs/api-notes.md).

- The client logs in at `<auth host>/auth/external` and uses GraphQL at `/app/waf/graphql/V1`. On HTTP 401 it tries `/app/i2/graphql/V1`.
- Batch queries (several top-level fields in one request) are rejected. Send one field per request.
- `publishChanges` needs a subfield selection: `publishChanges { isValid errors { message } }`.
- `enforcePolicy` returns a task. Poll it with `getTask` until it finishes.
- A failed mutation usually returns `{"data": {"<field>": null}, "errors": [...]}`. So wafguard raises on any GraphQL error, and also when a mutation returns `null` or `false`. Only read lookups accept partial data, because some tenants return enum values that the schema does not know.
- The agent installer accepts a new profile's token only after the profile has been published (`Unauthorized token`, error 102-003).
- A custom rule match is a JSON string. A leaf is `{"type":"condition","op":"equals","key":...,"value":[...]}`. A branch is `{"type":"operator","op":"and"|"or","items":[...]}`. The action is `{"key":"action","value":"drop"}`. This follows Check Point's `terraform-provider-infinity-next`.
- Offline unit tests (no network, no SSH, no API calls): `python -m unittest discover -s tests -v`.

## Security notes

- **API key.** `.env` holds the API key. `init` creates it readable by the owner only (where the OS supports it). `.env` is git-ignored. Environment variables override the file. The API client never prints the access key or the bearer token.
- **Agent registration token.** Anyone with this token can join agents to your profile. `apply` sends it to the host on the SSH session's standard input. It is not on the `ssh` command line, not in the generated script, and wafguard does not print it. wafguard also removes the token from any host output before it parses or shows it. On the host, Check Point's installer receives it as its `--token` argument. The `token` command writes it only to the file you name. A new file gets owner-only permissions on Linux and macOS; an existing file keeps its current permissions, so use a new file name. On Windows, restrict access to the file yourself. `*.token` files are git-ignored. Delete that file after use.
- **How the host script runs.** The script goes to `bash -s` on standard input, as raw bytes with LF line endings. `bash -s` reads its script from standard input while it runs, so a command that reads standard input (such as the agent uninstaller) could swallow the rest of the script. wafguard therefore wraps the script body in a function and calls it with standard input from `/dev/null`.
- **Local state.** `.wafguard/` holds the state files (tenant object IDs, the tunnel URL) and generated scripts. It is git-ignored.
- **Header log.** `/var/log/nginx/wafguard.log` stores client addresses, User-Agents, client hints and other selected request fields. That can be personal data. Turn off `header_log` when you do not need it. `destroy` does not delete this log file.
- **Echo page.** The echo page shows selected request headers, including `X-Forwarded-For`, to whoever opens it. Set `echo_path = ""` on a production site.
- **Quick tunnel.** It makes the host's NGINX reachable from the internet by anyone who has the URL. Use it for testing only. Remove it with `destroy`, or set `cloudflare_quick_tunnel = false` and run `apply`.
- **Listener and host names.** NGINX listens on `listen_port` (and on `tls_port` with TLS) on all IPv4 addresses, and on all IPv6 addresses when the host has IPv6. Only the asset's host names reach the upstream; every other host name gets 421. Firewall the upstream so that only the WAF host can reach it. Because the attachment fails open for a few seconds after each NGINX reload, you can also limit `listen_port` and `tls_port` to the tunnel (which connects from `127.0.0.1`) or your load balancer.
- **Upstream TLS.** For an `https://` upstream, NGINX verifies the upstream certificate by default (`upstream_tls_verify = true`). Turn it off only for an upstream you trust on a network you control.
- **Root on the host.** The host script runs as root. It downloads the agent installer from `sc1.checkpoint.com` and, for the tunnel, the latest `cloudflared` release from Cloudflare's GitHub releases. On hosts with SELinux enabled, it sets `httpd_can_network_connect` and labels the NGINX ports as `http_port_t`. Read [`wafguard/templates/install.sh`](wafguard/templates/install.sh) before you run it.
- **Removal.** `destroy` removes the tunnel, the demo site, the iptables and ip6tables redirect rules and the NGINX site. With `remove_packages_on_destroy = true` it also removes the agent, cloudflared and NGINX, but only if wafguard installed them. The agent is removed with its non-interactive uninstaller, `/etc/cp/scripts/cp-agent-uninstall.sh`, because `cpnano -u` asks "Are you sure? (Y/N)" on standard input. `destroy` does not undo the SELinux settings, does not restore the default NGINX site that `apply` removed when it installed NGINX, and does not remove `curl` or the SELinux tools. With `remove_packages_on_destroy = false`, NGINX stays without its default site.

## What has been tested

- Tested end to end on Ubuntu 22.04 with `target = "ssh"`: `apply`, `apply` again, `test`, `status`, `destroy`, and a second `destroy` run.
- Implemented but not tested: RHEL-family hosts (`dnf`, `yum`), the SELinux settings, a TLS listener with a real certificate, `redirect_from_port`, `target = "script"` and `target = "local"`.

## Limitations

- Only the Linux NGINX (Embedded) agent. No Kubernetes, Docker or other deployment types.
- One asset per config file. Use one file per site.
- One wafguard config per host. The NGINX site file, the systemd units and `/opt/wafguard` have fixed names. A second config on the same host replaces the first one's NGINX site, and `destroy` on either config removes the host setup of both.
- `apply` uses an existing asset with the same `asset_name` only with `--adopt`, and `destroy` then deletes it, even if wafguard did not create it.
- NGINX serves only the host names in `[waf] urls` and the current quick tunnel host. After a tunnel restart, the new tunnel URL gets 421 until the next `apply`.
- Configs with the same `profile_name` share one profile. Running `destroy` on the config that created it deletes the profile, even if other configs still use it.
- Rules are flat: one `and` or `or` across the conditions of a rule, no nesting.
- The quick tunnel URL changes when the tunnel restarts. It is not for production.
- Fingerprint rules, like the Muse rule, can be evaded by the client and can block real users. Measure first.
- The `mode` command accepts only `learn` and `prevent`.
- With `target = "script"`, `apply` does not run checks and `destroy` does not clean the host (see [the manual steps](#when-wafguard-cannot-reach-the-host-over-ssh)).
- The port redirect is not persistent across reboots. With `redirect_exclude_cidr` set, only IPv4 traffic is redirected.
- IPv6 listeners are added only when the host has IPv6 (`/proc/net/if_inet6`). With `redirect_exclude_cidr` set, IPv6 traffic is not redirected (the exclusion is IPv4 only).
- Changing `asset_name` or `profile_name` after an `apply` leaves the old asset or profile in the tenant. Run `destroy` first.

## Disclaimer

This is a community project. It is not an official Check Point product, and it is not endorsed or supported by Check Point Software Technologies. For CloudGuard WAF support, use your normal Check Point support channel. Do not open Check Point support cases about this tool.

You need your own CloudGuard WAF subscription. The tool changes your tenant and the hosts you point it at. Use it at your own risk, and test on non-production systems first.

The Muse findings describe what we observed in one test in October 2026. AI agents change often. Verify the behavior yourself before you rely on a rule.

Check Point, CloudGuard and Infinity are trademarks of Check Point Software Technologies Ltd. Meta, Muse, Cloudflare, NGINX and all other names are trademarks of their respective owners. They are used here only to identify the products.

## License

MIT. See [LICENSE](LICENSE).
