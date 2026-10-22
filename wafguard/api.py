"""Minimal client for the CloudGuard WAF (Infinity Next) GraphQL API.

Only the Python standard library is used. Secrets (access key, bearer token,
agent registration token) are never printed or logged by this module.
"""
from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request

# The WAF API has been served under two paths. Newer tenants answer on
# /app/waf, older ones on /app/i2. The first one that accepts the token wins.
GRAPHQL_PATHS = ("/app/waf/graphql/V1", "/app/i2/graphql/V1")

PRACTICE_MODES = {"learn": "Learn", "detect": "Learn", "prevent": "Prevent", "inactive": "Inactive"}


class WafApiError(RuntimeError):
    pass


class WafApi:
    def __init__(self, client_id: str, access_key: str, auth_url: str, timeout: int = 60):
        if not client_id or not access_key or not auth_url:
            raise WafApiError("CPWAF_CLIENT_ID, CPWAF_ACCESS_KEY and CPWAF_AUTH_URL are all required")
        m = re.match(r"(https://[^/]+)", auth_url.strip())
        if not m:
            raise WafApiError("CPWAF_AUTH_URL must be an https:// URL (copy it from the API key dialog)")
        self.base = m.group(1)
        auth_url = auth_url.strip().rstrip("/")
        self.auth_url = auth_url if auth_url.endswith("/auth/external") else self.base + "/auth/external"
        self._client_id = client_id.strip()
        self._access_key = access_key.strip()
        self.timeout = timeout
        self._token: str | None = None
        self._token_expiry = 0.0
        self._gql_path: str | None = None

    # ------------------------------------------------------------------ transport
    def _post(self, url: str, body: dict, token: str | None = None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read() or b""
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, raw[:400].decode(errors="replace")
        except urllib.error.URLError as exc:
            raise WafApiError(f"cannot reach {url}: {exc.reason}") from None
        except (http.client.HTTPException, OSError, ValueError) as exc:
            # Connection reset while reading, TLS errors, timeouts, invalid JSON.
            raise WafApiError(f"request to {url} failed: {exc.__class__.__name__}: {exc}") from None

    def login(self) -> dict:
        status, data = self._post(self.auth_url, {"clientId": self._client_id, "accessKey": self._access_key})
        if status != 200 or not isinstance(data, dict) or not data.get("success"):
            msg = data.get("message") if isinstance(data, dict) else data
            raise WafApiError(f"authentication failed (HTTP {status}): {msg}")
        body = data.get("data") or {}
        if not body.get("token"):
            raise WafApiError("authentication answer contained no token")
        self._token = body["token"]
        try:
            lifetime = int(body.get("expiresIn", 1800))
        except (TypeError, ValueError):
            lifetime = 1800
        self._token_expiry = time.time() + lifetime - 120
        return {"region_host": self.base.split("//")[1]}

    def _ensure_token(self):
        if not self._token or time.time() > self._token_expiry:
            self.login()

    def gql(self, query: str, variables: dict | None = None, allow_partial: bool = False) -> dict:
        """Run one GraphQL operation.

        Any error raises WafApiError. A failing mutation usually comes back as
        {"data": {"field": null}, "errors": [...]}, so errors are never ignored
        just because "data" is present. Read queries may pass allow_partial=True
        to accept partial data (for example enum values this client does not know).
        """
        self._ensure_token()
        paths = (self._gql_path,) if self._gql_path else GRAPHQL_PATHS
        last = None
        for path in paths:
            status, data = self._post(self.base + path, {"query": query, "variables": variables or {}}, self._token)
            if status == 401 and not self._gql_path:
                last = (status, data)
                continue
            self._gql_path = path
            if status != 200 or not isinstance(data, dict):
                raise WafApiError(f"GraphQL HTTP {status}: {str(data)[:400]}")
            errors = data.get("errors")
            if errors and not (allow_partial and data.get("data")):
                raise WafApiError("GraphQL error: " + "; ".join(e.get("message", "?") for e in errors))
            return data.get("data") or {}
        raise WafApiError(f"no WAF GraphQL endpoint accepted the token (last: HTTP {last[0]}). "
                          "Create the API key for the CloudGuard WAF service.")

    def _mutate(self, query: str, variables: dict, field: str, what: str):
        """Run a mutation and insist on a non-null, non-false result."""
        result = self.gql(query, variables).get(field)
        if result is None or result is False:
            raise WafApiError(f"{what} was rejected by the API ({field} returned {json.dumps(result)})")
        return result

    # ------------------------------------------------------------------ lookups
    def find_profile(self, name: str) -> dict | None:
        d = self.gql("query($n:String){ getProfiles(matchSearch:$n){ id name } }", {"n": name}, allow_partial=True)
        return next((p for p in d.get("getProfiles") or [] if p and p.get("name") == name), None)

    def profile_token(self, profile_id: str) -> str:
        d = self.gql("query($i:ID!){ getEmbeddedProfile(id:$i){ id authentication { token } } }", {"i": profile_id})
        prof = d.get("getEmbeddedProfile") or {}
        token = (prof.get("authentication") or {}).get("token")
        if not token:
            raise WafApiError("profile exists but has no reusable registration token (is it an Embedded profile?)")
        return token

    def profile_agents(self, profile_id: str) -> list:
        d = self.gql("query($i:ID!){ getProfileAgents(id:$i){ id agentId name status policyVersion lastSeen } }",
                     {"i": profile_id}, allow_partial=True)
        return [a for a in d.get("getProfileAgents") or [] if a]

    def find_asset(self, name: str) -> dict | None:
        d = self.gql("query($n:String){ getAssets(matchSearch:$n, userDefined:true){ assets { id name assetType } } }",
                     {"n": name}, allow_partial=True)
        assets = (d.get("getAssets") or {}).get("assets") or []
        return next((a for a in assets if a and a.get("name") == name), None)

    def get_asset(self, asset_id: str) -> dict | None:
        d = self.gql("""query($i:ID!){ getWebApplicationAsset(id:$i){
            id name upstreamURL URLs { id URL }
            profiles { id name }
            behaviors { id name type }
            sourceIdentifiers { id sourceIdentifier values { id IdentifierValue } }
            practices { practice { id name } mainMode } } }""", {"i": asset_id}, allow_partial=True)
        return d.get("getWebApplicationAsset")

    def find_practice(self, name: str) -> dict:
        d = self.gql("{ getPractices { id name practiceType } }", allow_partial=True)
        for p in d.get("getPractices") or []:
            if p and p.get("name", "").lower() == name.lower():
                return p
        raise WafApiError(f"practice '{name}' not found in the tenant")

    def find_trigger(self, name: str) -> dict:
        d = self.gql("{ getTriggers { id name triggerType } }", allow_partial=True)
        for t in d.get("getTriggers") or []:
            if t and t.get("name", "").lower() == name.lower():
                return t
        raise WafApiError(f"log trigger '{name}' not found in the tenant")

    def find_behavior(self, name: str) -> dict | None:
        d = self.gql("query($n:String){ getBehaviors(matchSearch:$n, includePrivateBehaviors:true){ id name behaviorType } }",
                     {"n": name}, allow_partial=True)
        return next((b for b in d.get("getBehaviors") or [] if b and b.get("name") == name), None)

    # ------------------------------------------------------------------ create / update
    def create_embedded_profile(self, name: str, max_agents: int) -> str:
        res = self._mutate("mutation($p:EmbeddedProfileInput){ newEmbeddedProfile(profileInput:$p){ id } }",
                           {"p": {"name": name, "authentication": {"maxNumberOfAgents": max_agents},
                                  "profileManagedBy": "Management"}},
                           "newEmbeddedProfile", f"creating profile '{name}'")
        return res["id"]

    def create_asset(self, *, name, urls, upstream, profile_id, practice_id, trigger_id, mode, source_identifier) -> str:
        asset = {"name": name, "state": "Active", "URLs": urls, "upstreamURL": upstream,
                 "profiles": [profile_id],
                 "practices": [{"practiceId": practice_id, "mainMode": PRACTICE_MODES[mode], "triggers": [trigger_id]}]}
        if source_identifier:
            asset["sourceIdentifiers"] = [source_identifier]
        res = self._mutate("mutation($a:WebApplicationAssetInput!){ newWebApplicationAsset(assetInput:$a){ id } }",
                           {"a": asset}, "newWebApplicationAsset", f"creating asset '{name}'")
        return res["id"]

    def update_asset_urls(self, asset_id: str, add: list, remove_ids: list):
        if add or remove_ids:
            self._mutate("mutation($i:ID!,$a:[URL],$r:[ID]){ updateWebApplicationURLs(id:$i, addURL:$a, removeURL:$r) }",
                         {"i": asset_id, "a": add or None, "r": remove_ids or None},
                         "updateWebApplicationURLs", "updating the asset URLs")

    def update_asset(self, asset_id: str, fields: dict):
        self._mutate("mutation($i:ID!,$a:WebApplicationAssetUpdateInput!){ updateWebApplicationAsset(id:$i, assetInput:$a) }",
                     {"i": asset_id, "a": fields}, "updateWebApplicationAsset",
                     "updating the asset (" + ", ".join(sorted(fields)) + ")")

    def set_mode(self, asset_id: str, practice_id: str, mode: str):
        self._mutate("mutation($a:String!,$p:ID!,$m:PracticeMode){ updatePracticeModeForAsset(assetId:$a, practiceId:$p, mainMode:$m) }",
                     {"a": asset_id, "p": practice_id, "m": PRACTICE_MODES[mode]},
                     "updatePracticeModeForAsset", f"setting mode {mode}")

    def create_exception_behavior(self, name: str, owner_id: str, exceptions: list) -> str:
        res = self._mutate("mutation($o:ID,$b:ExceptionBehaviorInput){ newExceptionBehavior(ownerId:$o, behaviorInput:$b){ id } }",
                           {"o": owner_id, "b": {"name": name, "visibility": "Local", "exceptions": exceptions}},
                           "newExceptionBehavior", f"creating custom rules '{name}'")
        return res["id"]

    def delete_behavior(self, behavior_id: str):
        self._mutate("mutation($i:ID!){ deleteBehavior(id:$i) }", {"i": behavior_id}, "deleteBehavior", "deleting custom rules")

    def delete_asset(self, asset_id: str):
        self._mutate("mutation($i:String!){ deleteAsset(id:$i) }", {"i": asset_id}, "deleteAsset", "deleting the asset")

    def delete_profile(self, profile_id: str):
        try:
            self.gql("mutation($i:ID){ revokeAllAgentsFromProfile(profileId:$i) }", {"i": profile_id})
        except WafApiError:
            pass
        self._mutate("mutation($i:ID!){ deleteProfile(id:$i) }", {"i": profile_id}, "deleteProfile", "deleting the profile")

    # ------------------------------------------------------------------ publish
    def publish(self) -> None:
        """Publish pending changes. A new profile's registration token is only
        accepted by the agent installer after the profile has been published."""
        d = self.gql("mutation{ publishChanges { isValid errors { message } } }").get("publishChanges")
        if not d:
            raise WafApiError("publish returned no result")
        if not d.get("isValid"):
            raise WafApiError("publish rejected: " + "; ".join(str((e or {}).get("message", "?")) for e in d.get("errors") or []))

    def publish_and_enforce(self, profile_ids: list, wait_seconds: int = 180) -> str:
        self.publish()
        task = self.gql("mutation($p:[ID!]){ enforcePolicy(profilesIds:$p){ id status } }", {"p": profile_ids}).get("enforcePolicy")
        if not task or not task.get("id"):
            raise WafApiError("enforce returned no task")
        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            t = self.gql("query($i:ID!){ getTask(id:$i){ status message } }", {"i": task["id"]}).get("getTask") or {}
            if t.get("status") not in ("InProgress", "Pending", None):
                if t.get("status") != "Succeeded":
                    raise WafApiError(f"enforce finished with status {t.get('status')}: {t.get('message') or ''}")
                return "Succeeded"
            time.sleep(5)
        raise WafApiError("enforce task did not finish in time")


# ---------------------------------------------------------------------- helpers
def build_match(conditions: list, logic: str = "and") -> str:
    """Convert config conditions into the WAF API match string (a JSON tree).

    Format matches Check Point's Terraform provider (terraform-provider-infinity-next):
    a leaf is {"type":"condition","op":<op>,"key":<key>,"value":[...]} and a
    branch is {"type":"operator","op":"and"|"or","items":[...]}.
    """
    leaves = []
    for c in conditions:
        value = c["value"] if isinstance(c["value"], list) else [c["value"]]
        leaves.append({"type": "condition", "op": c.get("op", "equals"), "key": c["key"], "value": [str(v) for v in value]})
    tree = leaves[0] if len(leaves) == 1 else {"type": "operator", "op": logic, "items": leaves}
    return json.dumps(tree)


def build_action(action: str) -> str:
    return json.dumps({"key": "action", "value": action})


def source_identifier_input(spec: str) -> dict | None:
    """'source-ip' | 'x-forwarded-for' | 'header:<name>' | 'cookie:<name>' -> API input."""
    spec = (spec or "source-ip").strip()
    low = spec.lower()
    if low in ("", "source-ip", "sourceip"):
        return None  # tenant default
    if low in ("x-forwarded-for", "xff"):
        return {"sourceIdentifier": "XForwardedFor", "values": []}
    if low.startswith("header:"):
        return {"sourceIdentifier": "HeaderKey", "values": [spec.split(":", 1)[1]]}
    if low.startswith("cookie:"):
        return {"sourceIdentifier": "Cookie", "values": [spec.split(":", 1)[1]]}
    raise ValueError(f"unknown source_identifier '{spec}'")
