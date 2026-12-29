# How it works

This page describes what `wafguard` does, step by step, on the CloudGuard WAF
side and on the protected host. It follows the code in `wafguard/` and the host
scripts in `wafguard/templates/`.

## Contents

- [The pieces](#the-pieces)
- [Requirements](#requirements)
- [What has been tested](#what-has-been-tested)
- [Commands](#commands)
- [What `apply` does](#what-apply-does)
- [The request path](#the-request-path)
- [Files and services on the host](#files-and-services-on-the-host)
- [State on your machine](#state-on-your-machine)
- [Running `apply` again](#running-apply-again)
- [What `destroy` removes](#what-destroy-removes)
- [Secrets](#secrets)
- [Disclaimer](#disclaimer)

## The pieces

```
 your machine                                Infinity Portal (CloudGuard WAF)
 python -m wafguard ---- API (GraphQL) ----> profile, asset, practice, custom rules, logs
   |                                                    ^
   | SSH (target = "ssh")                               | agent: registration,
   |                                                    | policy pull, logs
   v                                                    v
 Linux host
   NGINX + CloudGuard WAF attachment  <------------->  nano-agent
   listens on :listen_port (8080), plus :tls_port (443) with TLS
   a Host the asset does not cover gets HTTP 421 and is never proxied
     ^                                  |
     |                                  v  only if the WAF allows it
 [Cloudflare quick tunnel, optional]   upstream (your site, or the demo
     ^                                  site on 127.0.0.1:8000)
     | HTTP or HTTPS
 visitor
```

- **Your machine** runs `python -m wafguard`. wafguard is the only part that
  calls the CloudGuard WAF API. For `target = "ssh"`, it also connects to the
  host over SSH.
- **The host** is a Linux machine. wafguard installs NGINX as a reverse proxy and
  the CloudGuard WAF nano-agent, which plugs into NGINX through its attachment
  module. The agent connects to Check Point's cloud to register, pull policy and
  send logs.
- **Host names.** NGINX serves the site only for the protected host names: the
  host names of `[waf] urls` and the quick-tunnel host. These are the same host
  names that are registered on the asset. A default server on `listen_port`
  (and `tls_port`) answers a request for any other Host, including a request to
  the host's IP address, with HTTP 421. Such a request never reaches the
  upstream through NGINX. See [step 3](#3-prepare-the-host) and
  [step 4](#4-work-out-the-asset-urls).
- **The upstream** is the site you protect. wafguard puts NGINX and the WAF in
  front of it. It does not change any firewall, so it does not block direct
  access. Only requests that go through NGINX are inspected. You must close the
  other paths yourself:
  - Make sure the upstream accepts connections only from the NGINX host. The
    demo upstream listens on `127.0.0.1` only.
  - NGINX listens on `listen_port` (and `tls_port` with TLS) on every IPv4
    address, and on every IPv6 address when the host has IPv6
    (`/proc/net/if_inet6`). With the quick tunnel, `cloudflared`
    connects from `127.0.0.1`, so block inbound access to `listen_port` from
    other hosts. Otherwise a client can reach NGINX directly, without
    Cloudflare, and choose its own `X-Forwarded-For` value.

## Requirements

On your machine:

- Python 3.11 or later. Python 3.10 also works after `pip install tomli`. No other
  packages are needed.
- The OpenSSH client, for `target = "ssh"`. wafguard runs `ssh` with
  `BatchMode=yes`, so key-based login must work without a prompt.
  `BatchMode=yes` also stops `ssh` from asking you to accept an unknown host
  key, so the first run against a new host fails with "Host key verification
  failed". Connect once by hand (`ssh user@host`) to accept the host key, or
  add `ssh_args = ["-o", "StrictHostKeyChecking=accept-new"]`. If `check` says
  "no answer", run the same `ssh` command by hand to see the error. wafguard
  does not show the `ssh` error output there.
- A CloudGuard WAF API key in `.env`: `CPWAF_CLIENT_ID`, `CPWAF_ACCESS_KEY`,
  `CPWAF_AUTH_URL`. Create it in the Infinity Portal under Global Settings >
  API Keys > New, service "CloudGuard WAF", role Admin. Environment variables
  with the same names override the file.

On the host:

- Linux with systemd and `apt-get`, `dnf` or `yum`.
- Root, or a user with passwordless `sudo`.
- Outbound HTTPS to `sc1.checkpoint.com` (agent installer). The agent also needs
  outbound access to Check Point's cloud to register and pull policy. For the
  quick tunnel, also GitHub (cloudflared download) and Cloudflare.
- `python3` if you use the demo upstream. `iptables` (and `ip6tables` for the
  IPv6 mirror) if you use the port redirect (see
  [step 3.4](#3-prepare-the-host)).
- On RHEL-family hosts with SELinux: `setsebool` and `semanage`. The script
  installs `policycoreutils-python-utils` if `semanage` is missing.

## What has been tested

Tested end to end on Ubuntu 22.04 over SSH: `apply`, `apply` again on the same
host, `test`, `status`, `destroy`, and `destroy` run again after it finished.

Implemented but not tested on a live host:

- RHEL-family hosts (`dnf`, `yum`, the cloudflared `.rpm`);
- the SELinux settings;
- the TLS listener with a real certificate (`tls_cert`, `tls_key`);
- the port redirect (`redirect_from_port`);
- `target = "script"` and `target = "local"`.

## Commands

Every command except `init` takes `-c CONFIG`. The default is `config/muse.toml`.
For `check`, the config is optional. The global option `--env FILE` (default
`.env`) goes before the command, for example
`python -m wafguard --env other.env apply`.

| Command | What it does |
|---|---|
| `init` | Copies `.env.example` to `.env` and makes it readable by you only (on Linux and macOS; on Windows protect the file yourself). Leaves an existing `.env` alone. |
| `check` | Logs in and runs one small query. With `-c`, it also validates the config, prints the config warnings, and, for `ssh` and `local` targets, confirms the host answers as root. |
| `apply` | Builds or updates everything, then runs the checks. `--no-checks` skips the checks. `--adopt` lets wafguard take over an existing asset with the same name that it has no state for (see [step 5](#5-create-or-update-the-web-application-asset-cloud)). |
| `test` | Runs the `[[checks.cases]]` again, without the initial settle wait. |
| `status` | Shows the asset (practice and mode, URLs, attached behaviors, source identifier), the agents registered to the profile (name, status, policy version, last seen as `YYYY-MM-DD HH:MM UTC`), the `Status`, `Policy version`, `Last policy update` and `Registration status` lines of `cpnano -s`, whether `nginx` and `wafguard-tunnel` are active, and the tunnel URL. |
| `mode learn` / `mode prevent` | Switches the asset's practice mode, publishes, enforces and waits for the agent. The next `apply` sets the mode from the config again. |
| `token --out FILE` | Writes the agent registration token to a file, readable by you only (on Linux and macOS; on Windows protect the file yourself), with an LF line ending. For `target = "script"`. |
| `destroy` | Removes what wafguard created. `--yes` skips the prompt. `--keep-host` leaves the host as it is. `--delete-profile` also deletes a profile wafguard did not create, but only when the state file records the profile ID. `--adopt` also deletes an asset with the configured name that wafguard has no state for. |

Exit codes: `0` success, `1` error (for `destroy`, also: a cloud step failed),
`2` one or more checks failed, `130` interrupted. `2` also means invalid
command-line arguments, for example an unknown command, `mode detect` or
`token` without `--out` (argparse prints the usage). `1` is also returned when
you answer no at the `destroy` prompt.

Errors are printed as one `[error]` line: config problems, API errors and host
script errors. Warnings are printed as `[!!]` lines and normally do not stop
the run. Exceptions: `check` exits with 1 when the host is not reachable as
root, `apply` exits with 1 when no public URL is known, and `destroy` exits
with 1 after a failed cloud step (see [What `destroy` removes](#what-destroy-removes)).

The API client treats every GraphQL error as a failure. A failed mutation often
comes back as `{"data": {"field": null}, "errors": [...]}`, so data in the
response is not taken as success. A mutation that returns `null` or `false`
also counts as failed. Most read-only lookups accept partial data, for example
when a response contains an enum value the client does not know. Network
problems (connection reset, TLS error, timeout, a response that is not JSON)
become a one-line message instead of a Python traceback. Details are in
[api-notes.md](api-notes.md).

## What `apply` does

### 1. Load the config and log in

- Reads the TOML file and fills in defaults. It checks the values and stops
  with an `[error]` line on the first problem:
  - `[waf]`: `asset_name` is set. `mode` is `learn`, `detect` or `prevent`.
    `source_identifier` is `source-ip`, `x-forwarded-for`, `header:<name>` or
    `cookie:<name>`. Every URL in `urls` is a full `http(s)` URL with a plain
    host name or address. `urls` may be empty only when the quick tunnel is on.
  - `[host]`: `target` is `ssh`, `local` or `script`, and `ssh` is set for
    `ssh`. `sudo` is `"auto"`, `true` or `false`. `ssh_args` is a list.
    `upstream` is `scheme://host[:port]`, with no path, query or user name.
    `demo_upstream = true` needs a local plain-HTTP upstream with a port, such
    as `http://127.0.0.1:8000`. `upstream_host_header` is `preserve` or
    `upstream`. `tls_cert` and `tls_key` are set together. `echo_path` is a
    plain path. The true/false keys are booleans.
  - Ports: `listen_port`, `echo_port`, `tls_port`, `redirect_from_port` (when
    not 0) and `[expose] tunnel_metrics_port` are between 1 and 65535.
  - Values that are written into the NGINX config or into `iptables` commands
    may contain only safe characters: `tls_cert` and `tls_key` are absolute
    paths without spaces, quotes, `;` or braces, `redirect_interface` is an
    interface name such as `eth0`, and `redirect_exclude_cidr` is an IPv4
    address or CIDR such as `10.0.0.0/8`.
  - `[[rules]]`: every rule has a unique name and at least one match condition.
    Every condition has a value and a known key and operator. The action is
    known. `logic` is `and` or `or`.
  - `[checks]`: `run_from` is `host` or `local`, and every case has `expect`.
- It prints a warning for every `headerValue` pattern that does not both start
  with `^` or `.*` and end with `$` or `.*`. See
  [step 6](#6-attach-the-custom-rules-cloud).
- Reads `.env` (environment variables win) and logs in to the API.
- Loads the state file `.wafguard/state-<asset name>.json` if it exists.

### 2. Find or create the agent profile (cloud)

- Looks for a profile named `[waf] profile_name` (default `wafguard-linux-nginx`).
  If one exists, wafguard uses it and does not create a second one. If the
  state file points to a different profile ID, wafguard prints a warning, uses
  the profile it found, and records that it did not create that profile.
- If none exists, creates an **Embedded** profile (the Linux / NGINX agent type),
  managed by Management, allowing `[waf] max_agents` agents (default 2). It
  records in the state file that wafguard created it. wafguard deletes only
  profiles it created, unless you pass `destroy --delete-profile`.
- A new profile is published right away, before wafguard touches the host. The
  agent installer rejects the token of a profile that was never published
  ("Unauthorized token", error 102-003). If this publish fails, the next
  `apply` tries again.

### 3. Prepare the host

How the host script runs depends on `[host] target`:

| Target | What happens |
|---|---|
| `ssh` | Runs `ssh -o BatchMode=yes -o ConnectTimeout=20 [ssh_args] <ssh> <remote>` and sends the script on standard input. `<remote>` is `bash -s` or `sudo -n bash -s`. With `sudo = "auto"`: a `root@` target runs without sudo, a `user@host` target uses sudo, and an SSH config alias checks `id -u` on the host and uses sudo only when not root. |
| `local` | Runs `bash -s`, or `sudo -n bash -s` when you are not root. Linux only. |
| `script` | Does not touch the host. Writes `.wafguard/install-<config name>.sh` for you to run. See below. |

For `ssh` and `local`, wafguard first reads the profile's registration token from
the API. It sends `IFS= read -r WAFGUARD_TOKEN` as the first line of standard
input, the token as the second line, then `export WAFGUARD_TOKEN` and the
script. `bash -s` runs the `read`, which consumes the token line. The `read` is
added by wafguard; it is not part of `install.sh`. So the token is not in the
script and not on the `ssh` command line. See [Secrets](#secrets).

The script is `wafguard/templates/install.sh`, with the config values (and the
profile ID) prepended as `WG_*` shell variables. wafguard wraps the body in a
shell function and calls it with standard input from `/dev/null`:

```bash
__wafguard_main() {
  # body of install.sh
}
__wafguard_main </dev/null
```

`bash -s` reads its script from standard input while it runs. Without the
wrapper, a command that reads standard input, such as the agent installer or
uninstaller, `apt` or `dpkg`, would read the rest of the script as its own
input, and that part of the script would never run. With the wrapper, bash
reads the whole function before it runs any of it.

wafguard sends standard input as raw bytes with LF line endings. On Windows,
text mode turned every line ending into CRLF, which bash rejects. Before
wafguard reads the output of the host, prints it or puts it in an error
message, it replaces the token with `<redacted-token>`.

The script must run as root. It works in `/opt/wafguard` (mode 700, or 755
when `demo_upstream = true`) and prints
`WAFGUARD_*` marker lines that the CLI reads. `WAFGUARD_WARNING` lines are
shown as `[!!] host:` warnings. A `WAFGUARD_ERROR` line or a non-zero exit code
stops `apply` with that message. The script times out after 900 seconds.

**3.1 Packages and SELinux.** If `nginx` is not installed, installs it with the
package manager, writes the marker `/opt/wafguard/installed-nginx`, and deletes
`/etc/nginx/sites-enabled/default` (the Debian and Ubuntu default site on port
80, which would stop NGINX from starting when port 80 is already in use).
Installs `curl` if it is missing. `apt-get` waits up to 5 minutes for the dpkg
lock, which a fresh Ubuntu machine often holds for unattended upgrades.

On a host where `getenforce` exists and SELinux is not disabled (RHEL family),
the script sets the boolean `httpd_can_network_connect`, so NGINX can connect
to the upstream, and labels `listen_port`, `echo_port` and, with TLS,
`tls_port` as `http_port_t` with `semanage`. It warns when it cannot set the
boolean or when `semanage` is missing. A failed port label is not reported.
This is implemented but not tested on RHEL. `destroy` does not undo it.

**3.2 Demo upstream** (`demo_upstream = true`). Writes a one-page site to
`/opt/wafguard/demo/index.html`. Creates the systemd service `wafguard-demo`
(`/etc/systemd/system/wafguard-demo.service`), which runs
`python3 -m http.server <port> --bind 127.0.0.1` in `/opt/wafguard/demo`. The
port is the port of `[host] upstream`, which must be a local plain-HTTP URL with
a port, such as `http://127.0.0.1:8000`. The service is restarted on every run.
With `demo_upstream = false`, a demo service left from an earlier run is
stopped and its unit file deleted.

**3.3 NGINX site.** Writes `/etc/nginx/conf.d/wafguard.conf`. The file contains:

- `server_names_hash_bucket_size 128;`, unless `/etc/nginx/nginx.conf` or
  another `.conf` file in `/etc/nginx/conf.d/` already sets it. Long host
  names, such as quick-tunnel names, do not fit NGINX's default bucket size.
  A setting in any other file, for example in `/etc/nginx/sites-enabled/`, is
  not detected. `nginx -t` then fails with a duplicate directive and `apply`
  stops.
- With `header_log = true` (the default): a `log_format wafguard` in JSON. Each line holds the
  time, client address, request line, status, Host, User-Agent,
  X-Forwarded-For, CF-Connecting-IP, CF-IPCountry, Accept, Accept-Language, the
  `Sec-CH-UA*` and `Sec-Fetch-Site/Mode/Dest` headers, Referer, Via, From,
  Signature-Agent and Signature.
- A **default server** on `listen_port` (default 8080). With `tls_cert` and
  `tls_key`, it also listens on `tls_port` (default 443) with TLS and the same
  certificate. It has `server_name _` and `return 421`. NGINX sends every
  request whose Host is not one of the protected host names to this server,
  including a request to the host's IP address. The request gets HTTP 421 and
  does not reach the upstream.
- The **site server**, on the same ports, with `server_name` set to the host
  names of `[waf] urls` plus the quick-tunnel host. It has
  `client_max_body_size 50m` and, with `header_log = true`,
  `access_log /var/log/nginx/wafguard.log wafguard;`. Requests answered with 421
  by the default server are not written to that log. Inside it:
  - With `echo_path` set: `location = <echo_path>` that proxies to
    `127.0.0.1:<echo_port>` (default 18081). `echo_path` is empty (off) by
    default.
  - `location /` that proxies to `[host] upstream`. It sets `Host` to the
    visitor's host (`upstream_host_header = "preserve"`) or to the upstream's
    host (`"upstream"`). It sets `X-Forwarded-For`, `X-Forwarded-Proto` and
    uses HTTP/1.1.
  - For an `https://` upstream: `proxy_ssl_server_name on`. With
    `[host] upstream_tls_verify = true` (the default), also `proxy_ssl_verify on`
    (depth 4) against the system CA bundle: the first file found of
    `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`
    and `/etc/ssl/ca-bundle.pem`. If none of them exists, the certificate is
    not verified and `apply` prints a warning. Set `upstream_tls_verify = false`
    for an upstream with a self-signed certificate.
- With `echo_path` set: a second `server` on `127.0.0.1:<echo_port>` that
  returns a fixed set of request headers as plain text: User-Agent, Accept,
  Accept-Language, Sec-CH-UA, Sec-CH-UA-Platform, Sec-CH-UA-Mobile,
  Sec-Fetch-Mode, X-Forwarded-For and Signature-Agent. The JSON header log has
  more fields.

The default server uses `default_server` on `listen_port` and `tls_port`. If
another site on the host already declares a `default_server` on one of these
ports, `nginx -t` fails and `apply` stops.

With the quick tunnel on, the file is written with the host names of
`[waf] urls` plus the tunnel host saved from the previous run. On the first run
the tunnel host is not known yet, so the file is written with the `[waf] urls`
hosts (or the placeholder `wafguard-pending.invalid` when there are none) and
written again in step 3.6, once the tunnel URL is known. On later runs the
tunnel normally keeps its URL, the file is already final and NGINX is not
reloaded. Every `listen` line has an IPv6 twin (`listen [::]:<port>`) when the
host has IPv6.

How the file is installed:

1. The new file is rendered. If it is identical to the current file, nothing
   changes and NGINX is not reloaded.
2. Otherwise the current file is backed up, the new file is moved in place, and
   `nginx -t` runs. It tests the whole NGINX configuration, so an error in
   another file on the host also fails it.
3. If `nginx -t` fails, the previous file is put back (or the new file is
   deleted when there was none before), and `apply` stops with "nginx rejected
   the generated configuration (previous state restored)", followed by the last
   lines of the `nginx -t` output.
4. If it passes, NGINX is enabled and reloaded, or started when it is not
   running.

The echo page is proxied on purpose. Content that NGINX answers itself with
`return` in the rewrite phase is not inspected by the WAF attachment. The extra
hop makes the echo request pass through the WAF like any other page.

**3.4 Port redirect.** On every run, the script first deletes every rule with
the comment `wafguard` from the `nat` table, `PREROUTING` chain, in `iptables`
and in `ip6tables`. Then, when `redirect_from_port` is not 0, it inserts a rule
at the top of that chain that redirects TCP traffic for `redirect_from_port` to
`listen_port`, with the comment `wafguard`.

- `redirect_interface` limits the rule to one interface.
  `redirect_exclude_cidr` skips sources in that range.
- If `ip6tables` is available, the same rule is added for IPv6; NGINX listens
  on IPv6 too when the host has it. When `redirect_exclude_cidr` is set (an
  IPv4 address or range only), the IPv6 rule is not added and a warning says
  that IPv6 traffic to that port is not redirected.
- A `PREROUTING` rule applies to traffic from other machines, not to
  connections made on the host itself.
- The rules are not saved, so they are gone after a reboot. A warning says so.
  Save them with your distribution's firewall tool, or run `apply` again.
- Setting `redirect_from_port` back to 0 removes the rules on the next `apply`.

**3.5 CloudGuard WAF nano-agent.**

- If `cpnano` is missing, the script downloads Check Point's official installer
  from `https://sc1.checkpoint.com/nanoagent/nanoegg` to `/opt/wafguard/nanoegg`
  and runs `nanoegg --install --token <token>`. The installer's output goes to
  `/opt/wafguard/agent-install.log`. On success it writes the marker
  `/opt/wafguard/installed-agent`.
- If `cpnano` exists, the script reads the agent's profile ID from `cpnano -s`:
  - Same profile as wafguard's, or no profile ID shown: the agent is left as it
    is.
  - Another profile, and wafguard installed the agent (the marker exists) or
    `[host] reregister_agent = true` (default `false`): the script uninstalls
    the agent and installs it again with this profile's token. From then on the
    agent has the marker, so `destroy` removes it when
    `remove_packages_on_destroy = true`, even if it was on the host before
    wafguard.
  - Another profile otherwise: `apply` stops with "the CloudGuard agent on this
    host is registered to another profile; set [host] reregister_agent = true
    to move it".
- To uninstall the agent, the script runs the agent's own non-interactive
  uninstaller, `/etc/cp/scripts/cp-agent-uninstall.sh`. `cpnano -u` asks
  "Are you sure? (Y/N)" on standard input, so it is used only when that script
  is missing, with the answer piped in. If `cpnano` is still there afterwards,
  `apply` stops with an error.
- It unsets the token and reports whether the attachment module
  (`ngx_cp_attachment`) is already referenced in `/etc/nginx/nginx.conf` or
  `/etc/nginx/modules-enabled/`: `loaded` or `pending`. On a new agent it is
  usually `pending`. The module arrives with the agent's first policy, and the
  agent then adds the `load_module` line itself. The script does not reload
  NGINX for this. `apply` confirms the attachment after enforcing (see
  [step 8](#8-wait-for-the-agent)).

**3.6 Cloudflare quick tunnel** (`[expose] cloudflare_quick_tunnel = true`).

- If `cloudflared` is missing, downloads the latest `.deb` (with `dpkg`) or
  `.rpm` from Cloudflare's GitHub releases, installs it and writes the marker
  `/opt/wafguard/installed-cloudflared`.
- Creates the systemd service `wafguard-tunnel`
  (`/etc/systemd/system/wafguard-tunnel.service`), which runs
  `cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:<tunnel_metrics_port> --url http://127.0.0.1:<listen_port>`.
  `[expose] tunnel_metrics_port` defaults to 20241.
- Restarts the service when its unit file changed (for example after a change
  of `listen_port` or `tunnel_metrics_port`) or when it is not running.
  Otherwise the tunnel keeps running and keeps its URL.
- Finds the public URL, `https://<random>.trycloudflare.com`. It asks
  cloudflared's metrics endpoint, `http://127.0.0.1:<tunnel_metrics_port>/quicktunnel`.
  If that gives no URL, it searches the journal of the current run of the
  service only, because older runs had other URLs. It tries for about 90
  seconds.
- When it finds the URL, it writes the NGINX site again with the tunnel host
  added to `server_name` (step 3.3) and reports the URL.
- When it finds no URL, it prints a warning. NGINX then answers requests
  through the tunnel with 421, and `apply` keeps the tunnel URL from the last
  run, if there is one.
- With `cloudflare_quick_tunnel = false`, a tunnel service left from an earlier
  run is stopped and its unit file deleted. The `cloudflared` package stays
  until `destroy`.

The tunnel gives a public HTTPS URL on port 443 with a trusted certificate and
no domain. It is for testing. The URL changes when the service restarts.
After a reboot or a restart of the service, the tunnel has a new URL that NGINX
and the asset do not know: requests get 421 until you run `apply` again.

At the end, the script warns if nothing listens on `listen_port`.

#### `target = "script"`

`apply` writes `.wafguard/install-<config name>.sh`, with LF line endings. The
file does not contain the token. It stops with an error unless
`WAFGUARD_TOKEN` is set.

With the tunnel on and no `[waf] urls` (as in `config/muse.toml`), the first
`apply` stops after writing the script with "no public URL known yet" and exit
code 1. That is expected: wafguard cannot see the tunnel URL for this target.

To use the script:

1. `python -m wafguard token -c CONFIG --out agent.token`
2. Copy the script and the token file to the host.
3. On the host, as root: `export WAFGUARD_TOKEN="$(cat agent.token)"`, then
   `bash install-<config name>.sh`. Delete the token file afterwards.
4. With the tunnel on, the script prints a `WAFGUARD_TUNNEL_URL=` line. Copy
   that URL into `[waf] urls`. Or set your own URL in `[waf] urls` and turn the
   tunnel off. Turning the tunnel off while `[waf] urls` is empty fails the
   config check.
5. Run `python -m wafguard apply -c CONFIG` again.
6. NGINX on the host accepts only the host names the script knew: those of
   `[waf] urls` when the script was written, plus the tunnel host it found. If
   you added a new host name to `[waf] urls`, or turned the tunnel off, run the
   newly written script on the host again (steps 2 and 3). Until then, NGINX
   answers the new host name with 421.

With this target, `apply` does not wait for the agent and does not run the
checks. Run `python -m wafguard test -c CONFIG`, which sends them from your
machine.
`destroy` does not touch the host.

### 4. Work out the asset URLs

The public URLs are `[waf] urls` plus the tunnel URL, when the tunnel is on.
Their host names are also the `server_name` list of the NGINX site (step 3.3).

The agent matches a request to an asset by the URL **as NGINX receives it**:
scheme, Host and local port. That is not the URL the visitor typed. So for each
public URL, wafguard registers these variants:

- the public URL itself;
- `http://<host>`;
- `http://<host>:<listen_port>`;
- with TLS on the host: `https://<host>`, and `https://<host>:<tls_port>` when
  `tls_port` is not 443.

Examples:

| Public URL | Settings | Registered on the asset |
|---|---|---|
| `https://abc-def.trycloudflare.com` | tunnel, no TLS on host | `https://abc-def.trycloudflare.com`, `http://abc-def.trycloudflare.com`, `http://abc-def.trycloudflare.com:8080` |
| `https://shop.example.com` | TLS on port 443 | `https://shop.example.com`, `http://shop.example.com`, `http://shop.example.com:8080` |

With the tunnel, cloudflared connects to NGINX over plain HTTP on port 8080, so
the agent sees `http://abc-def.trycloudflare.com:8080`.

### 5. Create or update the Web Application asset (cloud)

- Looks up the practice (`[waf] practice`, default
  `WEB APPLICATION BEST PRACTICE`) and the log trigger (`[waf] log_trigger`,
  default `Log Trigger`) by name.
- Finds the asset by the ID in the state file. If there is no ID, or that asset
  no longer exists, it looks for an asset named `[waf] asset_name`:
  - **None:** creates it, active, with the URLs, `upstreamURL` from
    `[host] upstream`, the profile, the practice in the configured mode with the
    log trigger, and the source identifier.
  - **One exists:** `apply` stops with an error, because this machine has no
    state for that asset and it may belong to someone else. Choose another
    `asset_name`, or run `apply --adopt` to let wafguard manage it. Its URLs,
    mode and wafguard rules then change, and `destroy` deletes it. This check
    runs after step 3, so the host is already prepared when `apply` stops here.
- **Existing asset** (from the state file, or adopted):
  - adds missing URLs and removes URLs that are not in the list;
  - updates the upstream URL and the source identifier if they changed;
  - links wafguard's profile if it is not linked yet (other linked profiles
    stay);
  - if the configured practice is not attached, attaches it with the configured
    mode and log trigger, and detaches the practice wafguard attached before
    (recorded in the state file). Other practices stay;
  - sets the practice mode.

Modes: `learn` and `detect` map to the API mode `Learn`. `prevent` maps to
`Prevent`.

Source identifier (`[waf] source_identifier`): `source-ip` (the default, leaves
the tenant default), `x-forwarded-for`, `header:<name>` or `cookie:<name>`. Use
`x-forwarded-for` behind a proxy, CDN or the quick tunnel. Otherwise every
visitor looks like the proxy. X-Forwarded-For is a request header, so a client
can set it to any value. Trust it only when every request comes through your
proxy. If clients can reach NGINX on `listen_port` directly, they can choose
their own source value.

### 6. Attach the custom rules (cloud)

All rules live in one exception behavior named `wafguard rules: <asset_name>`.

1. wafguard collects the rule sets to replace: the one in the state file, one
   named `wafguard rules: <asset_name>`, and rule sets that an earlier run could
   not delete (`orphan_behaviors` in the state file).
2. It detaches each of them from the asset and deletes it. If one cannot be
   deleted, it stays detached, so it no longer applies to the asset, and its ID
   is kept in the state file. The next `apply` or `destroy` tries again.
3. If there are enabled `[[rules]]`, it creates a new behavior with one custom
   rule (exception) per `[[rules]]` entry, owned by the asset, and makes sure it
   is attached.
4. If no rule is enabled, it creates nothing.

Each rule has `match` conditions joined by `logic` (`and` or `or`) and one
`action`: `drop`, `accept`, `skip` or `suppressLog`. Match keys: `hostName`,
`url`, `sourceIP`, `sourceIdentifier`, `countryCode`, `countryName`,
`headerName`, `headerValue`, `paramName`, `paramValue`, `paramLocation`,
`indicator`, `protectionName`. Operators: `equals` (default), `not-equals`,
`in`, `not-in`, `exist`. The wire format is in [api-notes.md](api-notes.md).

`action` defaults to `drop` and `logic` to `and`. `enabled = false` keeps a
rule in the file without sending it. `comment` defaults to the rule name and is
cut to 250 characters. Match keys are case-insensitive, and aliases such as
`host`, `uri` and `header-value` are accepted.

The CloudGuard WAF documentation marks the values of `hostName`,
`sourceIdentifier`, `headerName`, `headerValue` and `indicator` as regular
expressions. Verified on a live agent:

- A `headerValue` regular expression must match the **whole** header value. A
  pattern such as `gptbot` matches only a header whose whole value is
  `gptbot`. For a "contains" match, write `.*(gptbot).*`.
- The cloud lowercases rule values, so matching is effectively
  case-insensitive. `(?i)` is not needed. Write values in lower case.

wafguard warns about a `headerValue` that does not both start with `^` or `.*`
and end with `$` or `.*`, and suggests the `.*(...).*` form. The shipped
`facebookexternalhit` rule in `config/muse.toml` and the AI crawler rule in
`config/examples/ai-crawlers.toml` use `.*(...).*` in lower case. The Muse
rule, enabled in both shipped configs, keeps `"Chromium"` and `"Not[^"]*"` in
mixed case. It still matches, because the cloud lowercases rule values.

### 7. Publish and enforce (cloud)

wafguard first notes the agent's current policy version (`cpnano -s`). Then it
publishes the changes, starts an enforce for the profile, and polls the enforce
task every 5 seconds for up to 3 minutes. A publish that the API reports as not
valid, or an enforce task that ends with a status other than `Succeeded`, stops
`apply` with the API's message.

### 8. Wait for the agent

This step is skipped for `target = "script"`. It has two waits and a final
check.

**Policy.** The agent pulls policy on its own schedule, usually 1 to 2 minutes
after the enforce finishes. wafguard checks the host every 10 seconds, for up to
6 minutes, until:

- every public host name appears in `/etc/cp/conf/waap/waap.policy`;
- when rules exist, `/etc/cp/conf/exceptions/exceptions.policy` is not empty;
- if the agent already had a policy version before publishing, the version
  reported by `cpnano -s` has changed. On a new agent there is no earlier
  version, so wafguard waits until `cpnano -s` reports any policy version.

If this times out, wafguard prints a warning and continues. Checks may fail until
the agent catches up.

**NGINX attachment.** The attachment module arrives with the agent's first
policy. The agent then adds the `load_module` line to the NGINX config and
restarts NGINX itself. wafguard checks every 10 seconds, for up to 5 minutes,
until the running NGINX has the module loaded: `ngx_cp_attachment_module`
appears in `/proc/<pid>/maps` of the NGINX master process or one of its child
processes. On each check:

- if the module is not referenced in the NGINX config yet, it waits;
- if the module is referenced but has not been loaded for more than 60
  seconds, it runs `nginx -t` and reloads NGINX. It does this once only,
  because each reload opens a short fail-open window.

If this times out, wafguard warns that the NGINX attachment is not loaded yet.
Traffic passes uninspected until it is.

**Agent registration.** wafguard then asks the API for the agents registered to
the profile. If there are none, it prints a warning. If the host agent belongs
to another profile, set `[host] reregister_agent = true` and run `apply` again.

`mode learn` and `mode prevent` run the same waits and the same check.

### 9. Run the checks

Each `[[checks.cases]]` entry is a request (`path`, `method`, `headers`) and an
expected HTTP status (`expect`). `path` defaults to `/`, `method` to `GET`, and
`name` to `case N`. Only `expect` is required. The base URL is the tunnel URL when the tunnel
is on, otherwise the first `[waf] urls` entry.

- `settle_seconds` (default 20): wait first. The attachment fails open for a few
  seconds after every NGINX reload. `test` skips this wait.
- `run_from = "host"` (default): requests go out from the protected host with
  `curl`, through the public URL. `run_from = "local"`: from your machine. With
  `target = "script"`, the checks always run from your machine.
- Every request carries `Cache-Control: no-cache`. A case without a User-Agent
  is sent as `Mozilla/5.0 (wafguard check)`, from the host and from your
  machine, so it does not look like `curl` or Python. Each request times out
  after 25 seconds.
- Neither side follows redirects: a `301` or `302` is reported as it is.
- From the host, all cases run in one SSH call. wafguard keeps the status code
  that `curl` reports even when `curl` exits with an error after the response.
  A request without an HTTP response is shown as "no response".
- Every attempt runs all cases. The checks pass only when every case matches in
  the same attempt, so a case that passed in an earlier attempt and fails later
  counts as failed. If a case does not match, all cases run again after
  `retry_delay_seconds` (default 30), up to `retries` more times (default 3).
  The results shown are those of the last attempt.

Testing from the host is the default for a reason. In testing, repeated attack
probes from one source address were blocked at first and later allowed, while
other sources stayed blocked, with no exception configured. This looks like the
WAF's per-source learning. A source that has not sent probes before gives a
cleaner result.

`apply` exits with code 2 if a check fails.

## The request path

1. A visitor opens the public URL.
   - With the quick tunnel: Cloudflare's edge serves HTTPS on 443 and forwards
     the request through the tunnel to `cloudflared` on the host, which
     connects to `http://127.0.0.1:<listen_port>`.
   - Without it: the visitor reaches NGINX on `listen_port`, on `tls_port`, or on
     `redirect_from_port` through the iptables redirect.
2. NGINX picks a server by the Host header.
   - A protected host name (from `[waf] urls` or the tunnel) goes to the
     wafguard site server.
   - Any other Host, including the host's IP address, goes to the default
     server and gets HTTP 421. It is not proxied.
3. The CloudGuard WAF attachment module hands the request to the local
   nano-agent. The agent matches it to the asset by scheme, Host and local port.
   The asset has a URL for every host name the site server accepts (see
   [step 4](#4-work-out-the-asset-urls)).
4. The agent applies the asset's practice (learn or prevent) and the custom
   rules. A blocked request gets an HTTP 403 block page. Events go to the
   Infinity Portal through the log trigger.
5. An allowed request is proxied:
   - `echo_path` goes to the local echo server, which returns a fixed set of
     request headers;
   - everything else goes to the upstream.
6. With `header_log = true`, NGINX writes one JSON line per request to
   `/var/log/nginx/wafguard.log`.

For a few seconds after every NGINX reload, and until the attachment module is
loaded (step 8), the attachment fails open: requests pass without inspection.

## Files and services on the host

| Item | Created when | Removed by `destroy` |
|---|---|---|
| `/etc/nginx/conf.d/wafguard.conf` (and its `.wafguard-new` / `.wafguard-bak` temporary files) | always | yes |
| `/opt/wafguard/` (markers, `nanoegg`, `agent-install.log`, `demo/`, cloudflared package) | always | yes, the whole directory |
| `/etc/systemd/system/wafguard-demo.service`, service `wafguard-demo` | `demo_upstream = true` | yes. `apply` also removes it when `demo_upstream = false`. |
| `/etc/systemd/system/wafguard-tunnel.service`, service `wafguard-tunnel` | quick tunnel on | yes. `apply` also removes it when the tunnel is off. |
| `iptables` and `ip6tables` `nat PREROUTING` REDIRECT rules, comment `wafguard` | `redirect_from_port` set; rebuilt on every `apply`; not kept after a reboot | yes, every rule with that comment. `apply` also removes them when `redirect_from_port = 0`. |
| `/var/log/nginx/wafguard.log` | `header_log = true` (the default) | no |
| `/etc/nginx/sites-enabled/default` (Debian and Ubuntu default site) | deleted when wafguard installs NGINX | not restored |
| NGINX package | NGINX was missing | yes, if wafguard installed it and `remove_packages_on_destroy = true` (default) |
| CloudGuard WAF nano-agent (`cpnano`) | `cpnano` was missing, or wafguard re-registered it to its profile | same rule |
| `cloudflared` package | tunnel on and `cloudflared` was missing | same rule |
| `curl` package | `curl` was missing | no |
| SELinux boolean `httpd_can_network_connect`, `http_port_t` port labels, `policycoreutils-python-utils` package | SELinux not disabled | no |
| `load_module` line for the attachment in `/etc/nginx/nginx.conf` or `/etc/nginx/modules-enabled/` | added by the agent after its first policy | yes, when the agent is gone |

## State on your machine

| Path | Contents |
|---|---|
| `.env` | The API key. Never commit it. |
| `.wafguard/state-<asset name>.json` | IDs, flags and the tunnel URL: `profile_id`, `profile_created`, `profile_published`, `asset_id`, `asset_created`, `practice_id`, `behavior_id`, `orphan_behaviors`, `tunnel_url`. No secrets. |
| `.wafguard/install-<config name>.sh` | Only for `target = "script"`. No token inside. |

`<asset name>` is `[waf] asset_name` in lower case, each run of characters
other than a-z and 0-9 replaced by one `-`, with no leading or trailing `-`
(`asset` if nothing is left). So different asset names can share one state
file: `My App` and `my-app` both use `state-my-app.json`. For `config/muse.toml` the file is
`.wafguard/state-wafguard-muse-demo.json`.

`apply` and `destroy` save the state file after each step, so an interrupted
run leaves a state file that the next run can use.

The `.wafguard/` folder is relative to the directory you run wafguard from. Run
it from the project root. `.gitignore` excludes `.env`, `*.token` and
`.wafguard/`.

## Running `apply` again

`apply` is meant to be run again after every config change.

- **Profile:** reused by name. If the state file points to a different profile
  ID than the one found by name, wafguard uses the one found by name and
  records that it did not create it. No second profile is created.
  `[waf] max_agents` applies only when wafguard creates the profile. To change
  it later, edit the profile in the Infinity Portal.
- **Changing the profile:** if you change `profile_name`, the agent on the host
  is still registered to the old profile. The host script sees this and, if
  wafguard installed the agent or `reregister_agent = true`, re-registers it to
  the new profile (step 3.5). Otherwise `apply` stops with an error. The old
  profile is not deleted and stays linked to the asset. If wafguard created
  it, its ID is no longer in the state file, so delete it in the Infinity
  Portal yourself.
- **Host script:** safe to repeat. Packages are installed only if missing. The
  NGINX site file is written again and NGINX reloaded only when the file
  changes. The redirect rules are rebuilt. Features you turned off are
  removed: the tunnel service, the demo service and the redirect rules. The
  agent is left as it is while it is registered to the same profile. The demo
  service restarts.
- **Tunnel:** a running tunnel keeps running, so its URL stays the same. If its
  unit file changed, for example after a `listen_port` change, the tunnel
  restarts, gets a new URL, and the same `apply` registers it on the asset.
  The tunnel host from the last run is in the NGINX site file from the start,
  so a run with the same URL does not add a reload, and tunnel requests do
  not get 421. Only on the first run, or when the URL has changed, is the file
  written a second time with the new tunnel host. NGINX is then reloaded once
  more, and requests through the new URL get 421 until that is done.
- **Asset:** the URL list is made to match the config exactly. **URLs added by
  hand in the Infinity Portal are removed.** Put them in `[waf] urls`. The
  upstream, source identifier and mode are set from the config. wafguard's
  profile is linked if it is not. When you change `[waf] practice`, the new
  practice is attached with the log trigger and the previous one is detached.
  A changed `[waf] log_trigger` is not applied to an existing asset unless the
  practice also changes. To change it, edit the asset in the Infinity Portal.
- **Custom rules:** the `wafguard rules: <asset_name>` behavior is deleted and
  created again on every run. **Edits made to it in the portal are lost.** Other
  behaviors on the asset are not touched.
- **Publish, enforce, wait and checks** run every time.

If the tunnel URL changed since the last run, the asset is updated to the new URL.

## What `destroy` removes

`destroy` asks for confirmation unless you pass `--yes`. It reads the answer
from standard input. When there is no answer to read (for example in CI), it
treats that as "no" and cancels. In scripts, pass `--yes`. Then, in this order:

1. **Asset to delete.** The asset ID in the state file. Without one, an asset
   named `[waf] asset_name` is left alone, with a warning, unless you pass
   `--adopt`.
2. **Custom rules.** Collects the rule sets in the state file (including those
   an earlier run could not delete) and the one named
   `wafguard rules: <asset_name>`. Detaches each from the asset, when the asset
   is known, and deletes it.
3. Deletes the asset.
4. **Profile.** If wafguard created the profile, or you passed
   `--delete-profile`: publishes the changes so far without an enforce, revokes
   all agents from the profile, and deletes it. Normally the agent is removed
   in the host step. With `--keep-host` or `target = "script"`, the agent stays
   on the host, is revoked from the deleted profile, and does not receive the
   removal of the asset and rules. This needs the profile ID in the state
   file. Without a state file (another machine, or a deleted `.wafguard/`),
   the profile is kept, even with `--delete-profile`, and no message says so.
5. If the profile is kept and something was removed: publishes **and**
   enforces on that profile, so its agents drop the removed asset and rules.
   Without a profile ID in the state file, it only publishes.
6. Unless `--keep-host` or `target = "script"`: runs
   `wafguard/templates/uninstall.sh` on the host, as root, wrapped the same way
   as the install script.
7. If every cloud step succeeded, deletes the state file and exits with 0. If a
   cloud step failed (deleting a rule set, the asset or the profile, or a
   publish or enforce), it prints the number of failed steps, keeps the state
   file, and exits with 1.

The state file is saved after each cloud step. When deleting a rule set, the
asset or the profile fails, wafguard looks the object up. If it is already
gone, the step counts as done. So running `destroy` again after a partial run
finishes the job. The host step runs even when a cloud step failed.

The uninstall script:

- stops, disables and deletes the `wafguard-tunnel` and `wafguard-demo` services;
- deletes every `nat PREROUTING` rule with the comment `wafguard`, in
  `iptables` and `ip6tables`;
- deletes `/etc/nginx/conf.d/wafguard.conf` and its temporary files;
- with `remove_packages_on_destroy = true` and only for what wafguard installed
  (marker files in `/opt/wafguard`): uninstalls the agent with
  `/etc/cp/scripts/cp-agent-uninstall.sh` (`cpnano -u` asks "Are you sure?
  (Y/N)" on standard input, so it is only the fallback), removes `cloudflared`,
  and stops and removes NGINX. If `cpnano` is still there after the agent
  uninstaller, `destroy` prints `agent unchanged` and the warning
  `[!!] host: the agent uninstaller did not remove cpnano`;
- if the agent is gone, removes the attachment's `load_module` line from
  `/etc/nginx/nginx.conf` and `/etc/nginx/modules-enabled/` so an existing NGINX
  keeps working;
- if NGINX is not removed (it was already there, or
  `remove_packages_on_destroy = false`), reloads it so it keeps serving your
  other sites;
- deletes `/opt/wafguard`.

It does not remove: `.env`, a profile wafguard did not create (unless
`--delete-profile`), an agent that was there before and that wafguard did not
re-register, an NGINX that was there before, `curl`,
`/var/log/nginx/wafguard.log`, the SELinux settings,
`.wafguard/install-<config name>.sh`, or a token file written with
`token --out`.

For `target = "script"`, clean the host yourself. You can copy
`wafguard/templates/uninstall.sh` to the host and run it as root, but set
`WG_REMOVE_PACKAGES` first, because the CLI normally adds it:
`WG_REMOVE_PACKAGES=1 bash uninstall.sh` (or `0` to keep the packages). Without
it the script stops part way, after removing the services, the redirect rules
and the NGINX site file. It then never reloads NGINX, removes packages or
deletes `/opt/wafguard`.

## Secrets

- The API key is read from `.env` or the environment. wafguard never prints it.
  `init` creates `.env` readable by you only on Linux and macOS. On Windows,
  protect the file yourself.
- The agent registration token lets agents join your profile. wafguard reads it
  from the API and sends it on the standard input of `ssh` (or of local `bash`
  for `target = "local"`). It never puts it on a command line, in the
  generated install script, or in its output. Only `token --out` writes it to
  a file, at your request. It refuses a token that contains a line break.
- wafguard replaces the token with `<redacted-token>` in everything the host
  sends back, before it reads, prints or raises any of it.
- On the host, the script passes the token to Check Point's installer as
  `--token`, which is how the installer takes it. While the installer runs, the
  token is visible in the host's process list. The script unsets it afterwards.
- `token --out FILE` creates the file readable and writable by you only (on
  Linux and macOS; on Windows protect the file yourself) and ends the token
  with an LF line ending, because a CRLF would break registration on the Linux
  host. An existing file is overwritten and keeps its permissions. Name the
  file `*.token` so `.gitignore` keeps it out of git. Delete it when you are
  done.

## Disclaimer

This is a community project. It is not an official Check Point product, and it is
not endorsed or supported by Check Point. You need your own CloudGuard WAF
subscription. Use it at your own risk. All trademarks belong to their owners.
