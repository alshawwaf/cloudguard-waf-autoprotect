# CloudGuard WAF API notes

Notes for developers on the CloudGuard WAF GraphQL API, as `wafguard/api.py`
uses it. This is not official documentation. It records what worked while
building this project, plus the problems we hit. Behavior can differ by tenant,
region and API version. Check Point's own API documentation and its Terraform
provider (`terraform-provider-infinity-next`) are the references.

## Contents

- [Authentication](#authentication)
- [GraphQL endpoint](#graphql-endpoint)
- [Responses and errors](#responses-and-errors)
- [Operations used](#operations-used)
- [Assets](#assets)
- [Custom rules (exception behaviors)](#custom-rules-exception-behaviors)
- [Source identifiers](#source-identifiers)
- [Practice modes](#practice-modes)
- [Publish and enforce](#publish-and-enforce)
- [Agent profiles](#agent-profiles)
- [Removing objects (destroy)](#removing-objects-destroy)
- [Gotchas](#gotchas)
- [What was tested](#what-was-tested)
- [Using the client from Python](#using-the-client-from-python)
- [Disclaimer](#disclaimer)

## Authentication

Create the key in the Infinity Portal: Global Settings > API Keys > New,
service "CloudGuard WAF", role Admin. The dialog shows a Client ID, a Secret Key
and an Authentication URL. The Authentication URL is specific to your region.

Log in with a POST to `/auth/external` on that host:

```http
POST https://<auth host>/auth/external
Content-Type: application/json

{"clientId": "<client id>", "accessKey": "<secret key>"}
```

The fields wafguard reads from the answer:

```json
{"success": true, "data": {"token": "<bearer token>", "expiresIn": <seconds>}}
```

What wafguard does:

- Reads `CPWAF_CLIENT_ID`, `CPWAF_ACCESS_KEY` and `CPWAF_AUTH_URL` from `.env`
  in the current folder (`python -m wafguard init` creates it), or from the
  file given with `--env FILE` before the command. A non-empty environment
  variable of the same name takes precedence over the file.
- Requires `CPWAF_AUTH_URL` to be an `https://` URL and takes its scheme and
  host as the API base. If the URL does not end in `/auth/external`, it calls
  `<base>/auth/external`.
- Treats any status other than 200, or `success` not true, as a failed login.
- Sends the token as `Authorization: Bearer <token>` on every GraphQL call.
- Logs in again 2 minutes before `expiresIn` runs out (1800 seconds if the field
  is missing).

## GraphQL endpoint

```http
POST https://<auth host>/app/waf/graphql/V1
Authorization: Bearer <token>
Content-Type: application/json

{"query": "...", "variables": {...}}
```

The API has been served under two paths:

1. `/app/waf/graphql/V1` (tried first)
2. `/app/i2/graphql/V1` (fallback)

wafguard tries the next path only when the first answers HTTP 401. The first
path that does not answer 401 is kept for the rest of the session. If both
answer 401, the key is most likely not a CloudGuard WAF key.

`{ getAgentsCount }` is a cheap query to test a key and a path.
`python -m wafguard check` uses it.

## Responses and errors

wafguard treats every GraphQL error as a failure. The only exception is the
lookup queries, which may accept partial data.

- **HTTP status other than 200, or a body that is not a JSON object:** wafguard
  stops with the status and the first 400 characters of the body.
- **`errors` in the answer:** wafguard stops with the error messages, **even
  when `data` is present.** A failed mutation usually comes back as
  `{"data": {"<field>": null}, "errors": [...]}`, so the presence of `data`
  says nothing about success.
- **Partial data in lookups:** the read queries that look objects up (profiles,
  agents, assets, the asset itself, practices, triggers, behaviors) accept an
  answer with `errors` when the top-level `data` object is not empty. Some
  tenants return enum values that the published schema does not know, with an
  error next to the data. wafguard does not check that the requested field
  itself came back: if it is `null`, the lookup counts as "not found" (a
  practice or log trigger lookup then stops with "not found in the tenant").
  `getAgentsCount`, `getEmbeddedProfile`, `getTask` and all mutations do not
  accept partial data.
- **`null` or `false` from a mutation:** counts as rejected, even without
  `errors`. The message names the step and the value, for example
  `deleting the asset was rejected by the API (deleteAsset returned false)`.
- **Publish and enforce:** `publishChanges` with no result, or with
  `isValid: false`, is a failure, and the messages from its `errors` list are
  shown. `enforcePolicy` without a task ID is a failure.
- **Transport problems** (name resolution, refused connection, TLS errors,
  timeouts, a connection reset while reading, a 200 answer that is not valid
  JSON) become one-line messages: `cannot reach <url>: <reason>` or
  `request to <url> failed: <error type>: <detail>`.

All of these raise `WafApiError`. The command line prints `[error] <message>`
and exits with code 1. Malformed answers are handled too: a login answer
without `data.token` raises "authentication answer contained no token", a
non-numeric `expiresIn` falls back to 1800 seconds, and a `publishChanges`
error entry without `message` is shown as `?`.

## Operations used

Each call sends exactly one top-level field. See [Gotchas](#gotchas).

### Queries

| Query (as sent by wafguard) | Used for |
|---|---|
| `{ getAgentsCount }` | Key and path test (`check`) |
| `query($n:String){ getProfiles(matchSearch:$n){ id name } }` | Find the profile by name |
| `query($i:ID!){ getEmbeddedProfile(id:$i){ id authentication { token } } }` | Read the agent registration token |
| `query($i:ID!){ getProfileAgents(id:$i){ id agentId name status policyVersion lastSeen } }` | List the agents of the profile (`status`, and the agent check after enforce) |
| `query($n:String){ getAssets(matchSearch:$n, userDefined:true){ assets { id name assetType } } }` | Find the asset by name |
| `query($i:ID!){ getWebApplicationAsset(id:$i){ id name upstreamURL URLs { id URL } profiles { id name } behaviors { id name type } sourceIdentifiers { id sourceIdentifier values { id IdentifierValue } } practices { practice { id name } mainMode } } }` | Read the asset |
| `{ getPractices { id name practiceType } }` | Find the practice by name |
| `{ getTriggers { id name triggerType } }` | Find the log trigger by name |
| `query($n:String){ getBehaviors(matchSearch:$n, includePrivateBehaviors:true){ id name behaviorType } }` | Find the wafguard behavior by name |
| `query($i:ID!){ getTask(id:$i){ status message } }` | Poll the enforce task |

The name lookups filter the results for an exact name match on the client side.
Practice and trigger names are compared without regard to case.

`status` prints, for each agent of the profile, its name, status, policy
version and `lastSeen`. wafguard reads `lastSeen` as milliseconds since the
epoch and prints it as a UTC time (`YYYY-MM-DD HH:MM UTC`). A value that is not
a number is printed as it is. `status` also prints the host agent's own
`Status`, `Policy version`, `Last policy update` and `Registration status`
lines from `cpnano -s`.

### Mutations

| Mutation (as sent by wafguard) | Used for |
|---|---|
| `mutation($p:EmbeddedProfileInput){ newEmbeddedProfile(profileInput:$p){ id } }` | Create the Linux / NGINX agent profile |
| `mutation($a:WebApplicationAssetInput!){ newWebApplicationAsset(assetInput:$a){ id } }` | Create the asset |
| `mutation($i:ID!,$a:[URL],$r:[ID]){ updateWebApplicationURLs(id:$i, addURL:$a, removeURL:$r) }` | Add URLs (as strings) and remove URLs (by their IDs) |
| `mutation($i:ID!,$a:WebApplicationAssetUpdateInput!){ updateWebApplicationAsset(id:$i, assetInput:$a) }` | Change upstream, source identifiers, linked profiles, practices, attached behaviors |
| `mutation($a:String!,$p:ID!,$m:PracticeMode){ updatePracticeModeForAsset(assetId:$a, practiceId:$p, mainMode:$m) }` | Set learn or prevent |
| `mutation($o:ID,$b:ExceptionBehaviorInput){ newExceptionBehavior(ownerId:$o, behaviorInput:$b){ id } }` | Create the custom rules |
| `mutation($i:ID!){ deleteBehavior(id:$i) }` | Delete the custom rules |
| `mutation($i:String!){ deleteAsset(id:$i) }` | Delete the asset |
| `mutation($i:ID){ revokeAllAgentsFromProfile(profileId:$i) }` | Revoke agents before deleting a profile |
| `mutation($i:ID!){ deleteProfile(id:$i) }` | Delete the profile |
| `mutation{ publishChanges { isValid errors { message } } }` | Publish |
| `mutation($p:[ID!]){ enforcePolicy(profilesIds:$p){ id status } }` | Enforce; returns a task |

The update and delete mutations above are sent without a selection set. They
return a plain value. wafguard treats `null` or `false` as a rejection (see
[Responses and errors](#responses-and-errors)). wafguard ignores errors from
`revokeAllAgentsFromProfile`, from detaching a rule set (`removeBehaviors`,
which fails when the set is already detached) and from `getProfileAgents` in
the agent check after enforce and in `status` (where a failed lookup prints
"0 registered").

## Assets

`newWebApplicationAsset` input, as wafguard builds it for `config/muse.toml`
with a quick tunnel URL:

```json
{
  "name": "wafguard-muse-demo",
  "state": "Active",
  "URLs": [
    "https://abc-def.trycloudflare.com",
    "http://abc-def.trycloudflare.com",
    "http://abc-def.trycloudflare.com:8080"
  ],
  "upstreamURL": "http://127.0.0.1:8000",
  "profiles": ["<profile id>"],
  "practices": [
    {"practiceId": "<practice id>", "mainMode": "Prevent", "triggers": ["<log trigger id>"]}
  ],
  "sourceIdentifiers": [{"sourceIdentifier": "XForwardedFor", "values": []}]
}
```

- `sourceIdentifiers` is left out when the config uses the default `source-ip`.
- `URLs` holds each public URL plus the forms in which NGINX receives the
  request (see [Gotchas](#gotchas), "The asset URL must match").
- `upstreamURL` is `[host] upstream` as written. The config accepts only
  `scheme://host[:port]`: no path, query or user name. A path in NGINX
  `proxy_pass` would rewrite request paths.
- With a quick tunnel, the tunnel URL is read on the host from cloudflared's
  local metrics endpoint (`/quicktunnel` on `[expose] tunnel_metrics_port`,
  default 20241). If that gives no answer, wafguard reads the journal of the
  tunnel service's current run only, because earlier runs had other URLs. The
  URL changes when cloudflared restarts. `apply` then replaces the old URLs on
  the asset.

### Which asset wafguard manages

wafguard keeps the asset ID in a local state file,
`.wafguard/state-<asset-name-slug>.json` in the folder you run wafguard from.
The slug is the asset name in lowercase, with every run of characters other
than `a-z` and `0-9` replaced by `-`. On `apply`:

1. If the state has an asset ID and that asset exists, wafguard updates it.
2. Otherwise it looks the asset up by name. If an asset with that name exists
   and there is no state for it in that folder, `apply` stops, unless you pass
   `--adopt`. With `--adopt`, wafguard takes the asset over: its URLs,
   upstream, mode and wafguard rules change, and `destroy` deletes it.
3. If no asset with that name exists, wafguard creates it.

### Updating an asset

`updateWebApplicationAsset` fields wafguard uses:

| Field | Value |
|---|---|
| `upstreamURL` | New upstream URL |
| `addSourceIdentifiers` | List of source identifier inputs |
| `removeSourceIdentifiers` | List of source identifier IDs |
| `addProfiles` | List of profile IDs |
| `addPractices` | List of practice inputs (`practiceId`, `mainMode`, `triggers`) |
| `removePractices` | List of practice IDs |
| `addBehaviors` | List of behavior IDs |
| `removeBehaviors` | List of behavior IDs |

On an update, wafguard sends only what differs from the config:

- URLs to add and to remove (`updateWebApplicationURLs`);
- the upstream;
- the source identifier: the ones on the asset are removed and the configured
  one is added (none for `source-ip`);
- the profile: if the asset does not list the profile that will be enforced,
  it is linked with `addProfiles`;
- the practice: if `[waf] practice` is not attached, it is added with the
  configured mode and log trigger, and the practice that wafguard recorded on
  its last run is removed. Practices that wafguard did not record stay
  attached.

The mode is then set with `updatePracticeModeForAsset` on every `apply`.

Two config changes are not fully applied to an existing asset:

- A changed `[waf] log_trigger` is not applied while the same practice stays
  attached. The trigger is set only when the practice is added.
- A changed `[waf] profile_name` links the new profile but leaves the old one
  linked. wafguard never sends `removeProfiles`.

`updateWebApplicationURLs` takes new URLs as strings in `addURL` and existing URLs
by their IDs in `removeURL`. The IDs come from `getWebApplicationAsset` →
`URLs { id URL }`. wafguard sends `null` for an empty list.

## Custom rules (exception behaviors)

A custom rule is an **exception**. Exceptions live in an **exception behavior**,
which is attached to an asset. wafguard puts all rules of one asset into one
behavior named `wafguard rules: <asset_name>`.

```graphql
mutation($o:ID, $b:ExceptionBehaviorInput) {
  newExceptionBehavior(ownerId:$o, behaviorInput:$b) { id }
}
```

- `ownerId` is the asset ID.
- `behaviorInput` is `{"name": ..., "visibility": "Local", "exceptions": [...]}`.
- Each exception is `{"match": <string>, "actions": [<string>], "comment": <string>}`.
- wafguard then reads the asset and attaches the behavior with `addBehaviors`
  if it is not attached yet.
- wafguard trims comments to 250 characters.

**`match` and each action are JSON text inside a string**, not nested GraphQL
objects. The format comes from Check Point's Terraform provider
(`terraform-provider-infinity-next`).

### Match tree

- Leaf: `{"type": "condition", "op": <op>, "key": <key>, "value": [<string>, ...]}`
- Branch: `{"type": "operator", "op": "and" | "or", "items": [<leaf or branch>, ...]}`

A rule with one condition is sent as the leaf alone, without a branch around it.
`value` is always a list of strings.

Keys: `hostName`, `url`, `sourceIP`, `sourceIdentifier`, `countryCode`,
`countryName`, `headerName`, `headerValue`, `paramName`, `paramValue`,
`paramLocation`, `indicator`, `protectionName`.

Operators accepted by wafguard's config: `equals` (default), `not-equals`, `in`,
`not-in`, `exist`. The rules in this project only use `equals`.

### Regular expressions in rule values

The CloudGuard WAF documentation marks the values of `hostName`,
`sourceIdentifier`, `headerName`, `headerValue` and `indicator` as regular
expressions. Two details were verified for `headerValue` on a live agent. Treat
the other regular-expression keys the same way until you have tested them.

1. **The regex must match the whole value.** A `headerValue` of `gptbot` matches
   only a header whose entire value is `gptbot`, not a User-Agent that contains
   it. For "contains", write `.*(gptbot).*`. For an exact pattern, anchor it with
   `^...$`, as the Muse rule does.
2. **The cloud lowercases rule values.** Matching is therefore effectively
   case-insensitive: `.*(gptbot).*` also matches `GPTBot`, and `(?i)` is not
   needed. Write tokens in lowercase, so the rule reads the same as what the
   cloud stores.

A consequence of the lowercasing (not tested): regex escapes that differ only
in case change meaning. `\S`, `\D`, `\W` and `\B` would become `\s`, `\d`, `\w`
and `\b`. Use negated classes such as `[^\s]` or `[^0-9]` instead.

`python -m wafguard check -c CONFIG` and `apply` print a warning for every
`headerValue` that does
not both start with `^` or `.*` and end with `$` or `.*`, and suggest the
`.*(...).*` form. The shipped rules pass this check: the Muse fingerprint is
anchored with `^...$`, and the facebookexternalhit and AI crawler rules use
`.*(...).*` with lowercase tokens.

### Action

```json
{"key": "action", "value": "drop"}
```

Values: `drop`, `accept`, `skip`, `suppressLog`.

### Example

The Muse rule from `config/muse.toml`, decoded:

```json
{
  "type": "operator",
  "op": "and",
  "items": [
    {"type": "condition", "op": "equals", "key": "headerName", "value": ["sec-ch-ua"]},
    {"type": "condition", "op": "equals", "key": "headerValue",
     "value": ["^\\s*(\"Chromium\";v=\"[0-9]+\",\\s*\"Not[^\"]*\";v=\"[0-9]+\"|\"Not[^\"]*\";v=\"[0-9]+\",\\s*\"Chromium\";v=\"[0-9]+\")\\s*$"]}
  ]
}
```

The cloud stores this value in lowercase (`"chromium"`, `"not[^"]*"`). It still
matches, because matching ignores case.

The `newExceptionBehavior` variables as sent. Note that `match` and the action
are strings:

```json
{
  "o": "<asset id>",
  "b": {
    "name": "wafguard rules: wafguard-muse-demo",
    "visibility": "Local",
    "exceptions": [
      {
        "match": "{\"type\": \"operator\", \"op\": \"and\", \"items\": [{\"type\": \"condition\", \"op\": \"equals\", \"key\": \"headerName\", \"value\": [\"sec-ch-ua\"]}, {\"type\": \"condition\", \"op\": \"equals\", \"key\": \"headerValue\", \"value\": [\"^\\\\s*(\\\"Chromium\\\";v=\\\"[0-9]+\\\",\\\\s*\\\"Not[^\\\"]*\\\";v=\\\"[0-9]+\\\"|\\\"Not[^\\\"]*\\\";v=\\\"[0-9]+\\\",\\\\s*\\\"Chromium\\\";v=\\\"[0-9]+\\\")\\\\s*$\"]}]}",
        "actions": ["{\"key\": \"action\", \"value\": \"drop\"}"],
        "comment": "Muse's browser claims Chrome but its Sec-CH-UA lists only Chromium (no Google Chrome brand). See docs/muse-findings.md."
      }
    ]
  }
}
```

In code, `build_match()` and `build_action()` in `wafguard/api.py` produce these
strings.

### Changing rules

wafguard does not edit exceptions in place. On every `apply` it:

1. collects the old rule sets: the ID in its state, a behavior named
   `wafguard rules: <asset_name>`, and any rule set an earlier run could not
   delete;
2. detaches each one: `updateWebApplicationAsset` with `removeBehaviors`. An
   error here is ignored, because the set may already be detached;
3. deletes it: `deleteBehavior`. Detaching a local behavior usually deletes it
   already, so a failed delete counts as done, without a message, when the
   error says the set does not exist or a lookup by name no longer returns its
   ID. If the set is still there, wafguard assumes the detach in step 2
   worked (it does not check), prints a warning and keeps the ID in state, so
   the next `apply` or `destroy` tries again;
4. creates a new behavior with all enabled rules and attaches it. With no
   enabled rules, it creates nothing.

## Source identifiers

The source identifier tells the WAF which value identifies a client.

| Config value | API input |
|---|---|
| `source-ip` (default) | none (tenant default) |
| `x-forwarded-for` | `{"sourceIdentifier": "XForwardedFor", "values": []}` |
| `header:<name>` | `{"sourceIdentifier": "HeaderKey", "values": ["<name>"]}` |
| `cookie:<name>` | `{"sourceIdentifier": "Cookie", "values": ["<name>"]}` |

The config is validated: any other value, or `header:` / `cookie:` without a
name, stops every command that reads the config (`check` only with `-c`).
`sourceip` and `xff` are accepted as aliases.

Behind a proxy, CDN or tunnel, use `x-forwarded-for`. Otherwise every visitor
looks like the proxy. X-Forwarded-For is a request header, so a client can set
it to any value. Trust it only when every request comes through your proxy.

## Practice modes

`updatePracticeModeForAsset(assetId: String!, practiceId: ID!, mainMode: PracticeMode)`

| Config | `PracticeMode` |
|---|---|
| `learn` | `Learn` |
| `detect` | `Learn` |
| `prevent` | `Prevent` |

The client also knows `Inactive`, but the config does not accept it.
`python -m wafguard mode learn|prevent` sets the mode, then publishes and
enforces as below. It needs an asset created by `apply` first (an asset ID in
the state file). The next `apply` sets the mode from `[waf] mode` again, so
change the config as well to keep it.

## Publish and enforce

Changes take effect in stages.

1. **Publish.** `publishChanges { isValid errors { message } }`. If `isValid` is
   false, the errors say why.
2. **Enforce.** `enforcePolicy(profilesIds: [...]) { id status }` returns a task.
   Poll it with `getTask(id) { status message }`. `InProgress`, `Pending` and no
   status mean wait. `Succeeded` means done. Anything else is a failure.
   wafguard polls every 5 seconds for up to 3 minutes.
3. **Agent pull.** The agent fetches the policy on its own schedule, usually 1 to
   2 minutes after the task succeeds. wafguard watches the host for this, every
   10 seconds for up to 6 minutes:
   - the host name appears in `/etc/cp/conf/waap/waap.policy`;
   - `/etc/cp/conf/exceptions/exceptions.policy` is not empty when rules exist;
   - `cpnano -s` reports a `Policy version` that is not empty and differs
     from the one read before publishing. A new agent reports none, so any
     version counts.

   If these conditions are not met within 6 minutes, wafguard warns and
   continues with the next step.
4. **NGINX attachment.** The attachment module arrives with the agent's first
   policy, and the agent then adds `load_module` to the NGINX config itself.
   wafguard checks every 10 seconds, for up to 5 minutes, that the **running**
   NGINX (the master process or one of its workers) has
   `ngx_cp_attachment_module` mapped in memory (`/proc/<pid>/maps`). A
   `load_module` line in the config is not enough, because NGINX can still be
   running without the module. If the module is in the config but not loaded
   after 60 seconds, wafguard reloads NGINX once (only if `nginx -t` passes).
   It does not reload again, because every reload opens a short fail-open
   window. If this times out, wafguard warns that traffic passes uninspected
   until the attachment loads.
5. **Agent check.** wafguard lists the agents of the profile
   (`getProfileAgents`). If none is registered, it warns. The usual cause is a
   host agent that belongs to another profile (see
   [Agent profiles](#agent-profiles)).

With `target = "script"`, wafguard stops after step 2, because it has no access
to the host.

## Agent profiles

wafguard first looks for a profile with the configured `profile_name` and
reuses it, so repeated runs, or a lost state file, do not create duplicates. If
none exists, it creates an Embedded profile (the Linux / NGINX agent):

```json
{"name": "wafguard-linux-nginx", "authentication": {"maxNumberOfAgents": 2}, "profileManagedBy": "Management"}
```

`maxNumberOfAgents` is `[waf] max_agents` (default 2) and `name` is
`[waf] profile_name`.

wafguard records whether it created the profile. `destroy` deletes only a
profile that wafguard created, or, with `destroy --delete-profile`, the profile
whose ID is in the state file even if wafguard did not create it.

Publish a new profile before you use its token. The installer rejects the token
of a profile that was never published ("Unauthorized token", error 102-003).
`apply` publishes right after it creates a profile, before it touches the host.

### Registration token

Read the agent registration token with
`getEmbeddedProfile(id) { authentication { token } }`. The token lets an agent
join the profile. Treat it as a secret. The installer takes it as
`nanoegg --install --token <token>`.

How wafguard handles it:

- It sends the token on the host script's standard input, never on the local
  ssh or bash command line and never in a generated file. On the host, the
  official installer itself takes it as `--token`, so it is briefly in that
  process's arguments.
- It replaces the token with `<redacted-token>` in all host output before that
  output is parsed, shown or included in an error.
- For `target = "script"`, `python -m wafguard token --out FILE` writes the
  token with an LF line ending. On POSIX systems it creates the file with
  owner-only permissions. An existing file keeps its permissions, so write to
  a new path. On Windows, restrict access to the file yourself. A CRLF line ending would
  break registration on the Linux host.

### Agent registered to another profile

An agent receives the policy of the profile it is registered to. The install
script reads the agent's `Profile ID` from `cpnano -s`. If it is not the
configured profile:

- If wafguard installed the agent, or `[host] reregister_agent = true`, the
  agent is uninstalled and installed again with the new token.
- Otherwise `apply` stops with an error that names `reregister_agent`.

`cpnano -u` asks "Are you sure? (Y/N)" on standard input, so it cannot run
unattended. wafguard calls the agent's non-interactive uninstaller,
`/etc/cp/scripts/cp-agent-uninstall.sh`, instead. It falls back to answering
`y` to `cpnano -u` only if that script is missing.

### Deleting a profile

wafguard first calls `revokeAllAgentsFromProfile` (and ignores errors from it),
then `deleteProfile`.

## Removing objects (destroy)

`destroy` makes these API calls, in this order:

1. **Rule sets.** For the ID in state, a behavior named
   `wafguard rules: <asset_name>`, and any rule set kept from earlier runs:
   detach it from the asset (errors ignored), then `deleteBehavior`.
2. **Asset.** `deleteAsset`, only for the asset in the state file. An asset with
   the configured name but no state is left alone, unless you pass
   `destroy --adopt`.
3. **Profile.**
   - If wafguard created the profile (or with `--delete-profile`):
     `publishChanges` if steps 1 or 2 removed something, so the removal is
     published, then `revokeAllAgentsFromProfile` and `deleteProfile`, then
     `publishChanges` again. There is no enforce, because the host agent is
     removed next.
   - If the profile stays and steps 1 or 2 removed something:
     `publishChanges` and `enforcePolicy` on that profile, so its agents drop
     the removed asset and rules.
4. **Host.** The uninstall script runs on the host, unless `--keep-host`, or
   `target = "script"`. With `target = "script"` nothing runs on the host and
   no uninstall script is written; remove the host setup yourself.

Each step is saved to the state file as it completes. When a delete fails,
wafguard looks the object up. If the object is gone, the step counts as done
("already gone"), so a re-run after a partial `destroy` is safe. If an object
could not be removed, `destroy` keeps the state file, prints how many objects
remain, and exits with code 1.

Rule sets are an exception: `destroy` removes their IDs from the state file
even when a delete failed. A later run finds a leftover rule set only by its
name, `wafguard rules: <asset_name>`.

## Gotchas

**API**

1. **No batching.** A request with several top-level fields is rejected. Send one
   field per request.
2. **`publishChanges` needs a selection set.** `mutation { publishChanges }`
   fails. Use `publishChanges { isValid errors { message } }`.
3. **`enforcePolicy` is asynchronous.** It returns a task. Poll `getTask` until
   the status is final.
4. **Errors arrive next to data.** A failed mutation returns
   `{"data": {"<field>": null}, "errors": [...]}`. Check `errors` on every call,
   and check the mutation result for `null` or `false`. Read queries can return
   partial data (unknown enum values) together with errors. wafguard accepts
   that only for lookups.
5. **Argument types are not uniform.** `deleteAsset(id)` and
   `updatePracticeModeForAsset(assetId)` take `String!`. Most other IDs,
   including `getWebApplicationAsset(id)`, are `ID` or `ID!`. GraphQL checks
   variable types, so declare them as shown above.
6. **Rule match and action are JSON strings.** Encode the tree, then pass the
   string.
7. **Two endpoint paths.** `/app/waf/graphql/V1` and `/app/i2/graphql/V1`. Try
   both.
8. **Header regexes match the whole value, and the cloud lowercases them.**
   `gptbot` does not match a User-Agent that contains it; `.*(gptbot).*` does.
   See [Regular expressions in rule values](#regular-expressions-in-rule-values).

**Agent and NGINX**

9. **Publish a new profile before using its token.** For an Embedded profile
   that was never published, `nanoegg` fails with "Unauthorized token" (error
   102-003). Call `publishChanges` after `newEmbeddedProfile`, then install the
   agent.
10. **One agent, one profile.** A host agent registered to another profile does
    not receive this profile's policy. wafguard moves it only when wafguard
    installed it or `[host] reregister_agent = true`.
11. **`cpnano -u` is interactive.** It waits for an answer on standard input.
    Use `/etc/cp/scripts/cp-agent-uninstall.sh`.
12. **Scripts sent to `bash -s`.** bash reads the script from standard input
    while it runs it, so a command that reads standard input (the agent
    uninstaller, apt, dpkg) can swallow the rest of the script. wafguard wraps
    the script body in a function and calls it with standard input from
    `/dev/null`, so bash reads the whole body first. It sends the script as raw
    bytes with LF line endings, because text mode on Windows produced CRLF line
    endings, which bash rejects.
13. **The asset URL must match what NGINX receives.** The agent matches scheme,
    Host and local port, not the public HTTPS URL. A site served through a
    tunnel or load balancer to `http://...:8080` needs `http://<host>:8080` on
    the asset. wafguard registers these internal variants for you.
14. **Host names the asset does not cover.** The WAF inspects requests for the
    asset's URLs. wafguard's NGINX config has a default server on
    `listen_port` (and `tls_port`) that answers 421 for any Host the asset
    does not cover, so an unlisted host name can never reach the site without
    inspection. The site's own `server_name` lists the `[waf] urls` hosts and
    the quick-tunnel host. Long quick-tunnel names need
    `server_names_hash_bucket_size 128`, which wafguard adds unless the host's
    NGINX config already sets it. If `nginx -t` rejects the new config,
    wafguard restores the previous one and reports the reason.
15. **NGINX `return` is not inspected.** Content NGINX answers itself in the
    rewrite phase does not pass through the attachment. That is why the echo
    page is proxied to a second local server.
16. **A `load_module` line does not mean the module is loaded.** Check the
    running NGINX: `/proc/<pid>/maps` of the master or a worker process must
    list `ngx_cp_attachment_module`.
17. **Fail-open after reload.** The attachment lets traffic through for a few
    seconds after every NGINX reload while it registers again. wafguard
    reloads at most once while it waits for the attachment, and `apply` waits
    `settle_seconds` before the first check.
18. **Policy lag.** The agent pulls policy 1 to 2 minutes after enforce. A test
    run straight after enforce can see the old policy. wafguard's checks retry,
    but every attempt runs all cases again, and the checks pass only when all
    cases match in the same attempt. A case that passed early cannot hide a
    later failure. Host checks keep curl's status code even when curl exits
    non-zero. Local checks do not follow redirects, the same as curl.
19. **Per-source learning.** In testing, repeated attack probes from one source
    address were blocked at first and later allowed, while other sources stayed
    blocked, with no exception configured. This looks like the WAF's per-source
    learning. Test from a source that has not sent probes before. wafguard's
    checks run from the host by default.
20. **Proxies hide the client.** Behind a proxy or CDN, set
    `source_identifier = "x-forwarded-for"`. Clients can set that header
    themselves, so trust it only when every request comes through the proxy.

## What was tested

Tested end to end on Ubuntu 22.04: `apply`, `apply` again, `test`, `status`,
`destroy`, and `destroy` run a second time.

Not tested: RHEL-family hosts (dnf, yum), SELinux, the TLS listener with a real
certificate, `redirect_from_port`, `target = "script"` and `target = "local"`.

## Using the client from Python

The client is standard library only. The project is not an installable
package, so run this from the repository root (or put that folder on
`PYTHONPATH`), with the three variables exported. The example does not read
`.env`.

```python
import os
from wafguard.api import WafApi, WafApiError

api = WafApi(os.environ["CPWAF_CLIENT_ID"], os.environ["CPWAF_ACCESS_KEY"], os.environ["CPWAF_AUTH_URL"])
api.login()
print(api.gql("{ getAgentsCount }"))
print(api.find_practice("WEB APPLICATION BEST PRACTICE"))
```

API and transport failures raise `WafApiError` (see
[Responses and errors](#responses-and-errors) for the exceptions). A message
can span several lines when the server answers with an error page that is not
JSON. `gql(query, variables=None, allow_partial=False)` raises on any GraphQL
error.
Pass `allow_partial=True` only for a read query that may return partial data.
`create_asset` and `set_mode` take the mode as a lowercase config value
(`learn`, `detect`, `prevent` or `inactive`). Any other value, such as
`Prevent`, raises `KeyError`.

The client never prints the access key, the bearer token or the registration
token.

## Disclaimer

This is a community project. It is not an official Check Point product, and it is
not endorsed or supported by Check Point. You need your own CloudGuard WAF
subscription. Use it at your own risk. All trademarks belong to their owners.
