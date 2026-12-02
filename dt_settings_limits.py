#!/usr/bin/env python3
"""
Report Dynatrace Settings 2.0 limits vs. current usage.

Two kinds of limits are checked for every schema:

  1. Objects per scope   - schema-level "maxObjects" (only for multiObject schemas)
  2. List/set properties - "maxObjects" on a collection property inside the value,
                           e.g. "groupLaunchpads" in app:dynatrace.launcher:home.launchpad.
                           Usage = the longest list found in any single object of that scope.

Requirements:
    pip install -r requirements.txt

Configuration (a .env file next to the script; its values override variables already set
in the environment, because the script calls load_dotenv(override=True)):
    DT_ENV_URL    e.g. https://abc12345.live.dynatrace.com
                  (or https://{activegate}:9999/e/{env-id} for Managed/ActiveGate)

  Authentication - pick one (--auth auto uses the first one that is configured):
    1. API token (classic)        DT_API_TOKEN       scope: settings.read
    2. Platform token (bearer)    DT_PLATFORM_TOKEN  scopes: settings:schemas:read, settings:objects:read,
                                                     app-settings:objects:read (for app:* schemas)
    3. Browser login (OAuth, PKCE) - no token needed, you are redirected to the Dynatrace
       SSO login page and the scan starts after a successful login.
         DT_OAUTH_CLIENT_ID      OAuth client with grant type "Authorization code"
         DT_OAUTH_CLIENT_SECRET  optional (only if the client has a secret)
         DT_OAUTH_REDIRECT_PORT  optional, default 5344; the client's redirect URI must be
                                 http://localhost:<port>/auth/login
         DT_OAUTH_SCOPES         optional, default
                                 "settings:schemas:read settings:objects:read app-settings:objects:read"
                                 (settings:objects:read -> builtin:* schemas,
                                  app-settings:objects:read -> app:* schemas such as the Launcher)
         DT_APP_SETTINGS_PATH    optional, default /platform/app-settings/v2 (App Settings API)
         DT_PLATFORM_URL         optional, derived from DT_ENV_URL (https://<id>.apps.dynatrace.com)
         DT_SSO_URL              optional, derived from DT_ENV_URL (https://sso.dynatrace.com)

Without --schema-id / --filter the script scans the WHOLE schema list and reports
every schema that has a limit (objects per scope or list-property limit).

Examples:
    python dt_settings_limits.py --schema-id app:dynatrace.launcher:home.launchpad
    python dt_settings_limits.py --filter anomaly --filter launch
    python dt_settings_limits.py --min-pct 80 --csv limits.csv
    python dt_settings_limits.py --schema-id app:dynatrace.launcher:home.launchpad --dump-schema
    python dt_settings_limits.py --auth browser        # force interactive login
    python dt_settings_limits.py --object-mode multi   # only multiObject schemas
    python dt_settings_limits.py --object-mode single  # only non-multiObject schemas
    python dt_settings_limits.py --summary --csv summary.csv   # one row per schema instead of per scope
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import requests
from dotenv import load_dotenv

load_dotenv(override=True)

TIMEOUT = 60
MAX_RETRIES = 5
OBJECTS_LIMIT_LABEL = "(objects per scope)"


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #
class StaticAuth:
    """API token (classic) or platform token (bearer) - nothing to refresh."""

    def __init__(self, scheme: str, token: str):
        self.scheme, self.token = scheme, token

    def header(self) -> str:
        return f"{self.scheme} {self.token}"

    def refresh(self, stale_header: str | None = None) -> bool:
        return False


class OAuthBrowserAuth:
    """OAuth 2.0 authorization code flow with PKCE (S256) via the Dynatrace SSO.

    login() opens the browser, waits for the redirect on http://localhost:<port>/auth/login
    and exchanges the code for an access token (valid ~10 min). The refresh token, if
    issued, is kept in memory only and used to renew the access token transparently.
    """

    CALLBACK_PATH = "/auth/login"

    def __init__(self, sso_url: str, client_id: str, client_secret: str | None,
                 scopes: str, port: int, login_timeout: int = 300):
        self.sso_url = sso_url.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.scopes, self.port, self.login_timeout = scopes, port, login_timeout
        self.redirect_uri = f"http://localhost:{port}{self.CALLBACK_PATH}"
        self.access_token: str | None = None
        self.granted_scope: str = ""
        self.refresh_token: str | None = None
        self.expires_at = 0.0
        self._lock = threading.Lock()

    # -- interactive login -------------------------------------------------- #
    def login(self) -> None:
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        state = secrets.token_urlsafe(16)

        auth_url = f"{self.sso_url}/oauth2/authorize?" + urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.scopes,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })

        server = _CallbackServer(("127.0.0.1", self.port), _CallbackHandler, self.CALLBACK_PATH)
        try:
            print("Opening your browser to log in to Dynatrace...", file=sys.stderr)
            print(f"If it does not open, paste this URL into a browser:\n{auth_url}\n", file=sys.stderr)
            try:
                webbrowser.open(auth_url)
            except Exception:
                pass
            result = server.wait_for_result(self.login_timeout)
        finally:
            server.server_close()

        if result is None:
            raise RuntimeError(f"Login timed out after {self.login_timeout}s.")
        if "error" in result:
            raise RuntimeError(f"Login failed: {result['error']} {result.get('error_description', '')}".strip())
        if result.get("state") != state:
            raise RuntimeError("Login failed: state mismatch (possible CSRF), aborting.")
        if "code" not in result:
            raise RuntimeError("Login failed: no authorization code received.")

        self._token_request({
            "grant_type": "authorization_code",
            "code": result["code"],
            "redirect_uri": self.redirect_uri,
            "code_verifier": verifier,
        })
        print("Login successful.", file=sys.stderr)
        print(f"Requested scopes: {self.scopes}", file=sys.stderr)
        print(f"Granted scopes:   {self.granted_scope or '(not reported by the token response)'}",
              file=sys.stderr)

    # -- token handling ----------------------------------------------------- #
    def _token_request(self, data: dict) -> None:
        data = {**data, "client_id": self.client_id}
        if self.client_secret:
            data["client_secret"] = self.client_secret
        resp = requests.post(f"{self.sso_url}/sso/oauth2/token", data=data, timeout=TIMEOUT)
        if resp.status_code != 200:
            raise RuntimeError(f"Token request failed ({resp.status_code}): {resp.text[:300]}")
        body = resp.json()
        self.access_token = body["access_token"]
        self.refresh_token = body.get("refresh_token", self.refresh_token)
        self.granted_scope = body.get("scope", self.granted_scope)
        self.expires_at = time.time() + int(body.get("expires_in", 600))

    def header(self) -> str:
        # Renew shortly before expiry so a long scan keeps working.
        if self.refresh_token and time.time() > self.expires_at - 30:
            self.refresh()
        return f"Bearer {self.access_token}"

    def refresh(self, stale_header: str | None = None) -> bool:
        with self._lock:
            # Another thread may already have refreshed while we waited for the lock.
            if stale_header is not None and stale_header != f"Bearer {self.access_token}":
                return True
            if not self.refresh_token:
                return False
            try:
                self._token_request({"grant_type": "refresh_token", "refresh_token": self.refresh_token})
                return True
            except RuntimeError as exc:
                print(f"Token refresh failed: {exc}", file=sys.stderr)
                return False


class _CallbackServer(HTTPServer):
    def __init__(self, addr, handler, callback_path: str):
        super().__init__(addr, handler)
        self.callback_path = callback_path
        self.result: dict | None = None

    def wait_for_result(self, timeout: int) -> dict | None:
        self.timeout = 1
        deadline = time.time() + timeout
        while self.result is None and time.time() < deadline:
            self.handle_request()
        return self.result


class _CallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != self.server.callback_path:
            self.send_error(404)
            return
        self.server.result = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        ok = "code" in self.server.result
        body = ("<html><body style='font-family:sans-serif;text-align:center;margin-top:15%'>"
                f"<h2>{'Login successful' if ok else 'Login failed'}</h2>"
                "<p>You can close this tab and return to the terminal.</p></body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep the terminal quiet
        pass


def derive_platform_url(env_url: str) -> str | None:
    """https://abc.live.dynatrace.com -> https://abc.apps.dynatrace.com (None if unknown)."""
    parsed = urlparse(env_url)
    host = parsed.netloc
    mapping = (
        (".live.dynatrace.com", ".apps.dynatrace.com"),
        (".sprint.dynatracelabs.com", ".sprint.apps.dynatracelabs.com"),
        (".dev.dynatracelabs.com", ".dev.apps.dynatracelabs.com"),
    )
    if ".apps." in host and not parsed.path.strip("/"):
        return f"{parsed.scheme}://{host}"
    for old, new in mapping:
        if host.endswith(old) and not parsed.path.strip("/").startswith("e/"):
            return f"{parsed.scheme}://{host[: -len(old)]}{new}"
    return None


def derive_sso_url(host: str) -> str:
    if "sprint.dynatracelabs.com" in host or "sprint.apps.dynatracelabs.com" in host:
        return "https://sso-sprint.dynatracelabs.com"
    if "dev.dynatracelabs.com" in host or "dev.apps.dynatracelabs.com" in host:
        return "https://sso-dev.dynatracelabs.com"
    return "https://sso.dynatrace.com"


def build_auth(mode: str, env_url: str):
    """Return (auth, api_root, app_roots).

    api_root  - base URL of the classic Settings API v2
    app_roots - candidate base URLs of the App Settings API (app:* schemas); empty for API tokens
    """
    api_token = os.environ.get("DT_API_TOKEN")
    platform_token = os.environ.get("DT_PLATFORM_TOKEN")
    if mode == "auto":
        mode = "token" if api_token else "platform-token" if platform_token else "browser"

    classic_root = f"{env_url.rstrip('/')}/api/v2"

    if mode == "token":
        if not api_token:
            raise SystemExit("DT_API_TOKEN is not set.")
        return StaticAuth("Api-Token", api_token), classic_root, []

    platform_url = os.environ.get("DT_PLATFORM_URL") or derive_platform_url(env_url)
    if not platform_url:
        raise SystemExit("Cannot derive the platform URL from DT_ENV_URL. "
                         "Set DT_PLATFORM_URL, e.g. https://<env-id>.apps.dynatrace.com")
    api_root = f"{platform_url.rstrip('/')}/platform/classic/environment-api/v2"
    app_path = os.environ.get("DT_APP_SETTINGS_PATH", "/platform/app-settings/v2")
    # The docs list the endpoint as <env>.apps.dynatrace.com/v2/objects; try the gateway path
    # first and fall back to the bare /v2 path if the first one answers 404.
    app_roots = [f"{platform_url.rstrip('/')}{app_path}", f"{platform_url.rstrip('/')}/v2"]

    if mode == "platform-token":
        if not platform_token:
            raise SystemExit("DT_PLATFORM_TOKEN is not set.")
        return StaticAuth("Bearer", platform_token), api_root, app_roots

    # browser login
    client_id = os.environ.get("DT_OAUTH_CLIENT_ID")
    if not client_id:
        raise SystemExit("Browser login needs DT_OAUTH_CLIENT_ID (an OAuth client with grant type "
                         "'Authorization code' and redirect URI http://localhost:5344/auth/login).")
    port = int(os.environ.get("DT_OAUTH_REDIRECT_PORT", "5344"))
    sso_url = os.environ.get("DT_SSO_URL") or derive_sso_url(urlparse(platform_url).netloc)
    scopes = os.environ.get(
        "DT_OAUTH_SCOPES", "settings:schemas:read settings:objects:read app-settings:objects:read")
    auth = OAuthBrowserAuth(sso_url, client_id, os.environ.get("DT_OAUTH_CLIENT_SECRET") or None,
                            scopes, port)
    return auth, api_root, app_roots


# --------------------------------------------------------------------------- #
# API client
# --------------------------------------------------------------------------- #
def app_context_header(schema_id: str) -> dict:
    """Dt-App-Context header required by the App Settings API.

    Defaults to the app ID taken from the schema ID (app:<app-id>:<schema>), e.g.
    app:dynatrace.launcher:home.launchpad -> dynatrace.launcher. Override with DT_APP_CONTEXT.
    """
    value = os.environ.get("DT_APP_CONTEXT")
    if not value:
        parts = schema_id.split(":")
        value = parts[1] if len(parts) > 2 and parts[0] == "app" else ""
    return {"Dt-App-Context": value} if value else {}


class DynatraceClient:
    def __init__(self, api_root: str, auth, app_roots: list[str] | None = None):
        self.api_root = api_root.rstrip("/")
        self.app_roots = [r.rstrip("/") for r in (app_roots or [])]
        self._app_variant = 0
        self.auth = auth
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json"})

    def get(self, path: str, params: dict | None = None, root: str | None = None,
            extra_headers: dict | None = None) -> dict:
        url = f"{root or self.api_root}{path}"
        refreshed = False
        for attempt in range(1, MAX_RETRIES + 1):
            header = self.auth.header()
            resp = self.session.get(url, params=params, timeout=TIMEOUT,
                                    headers={"Authorization": header, **(extra_headers or {})})
            if resp.status_code == 401 and not refreshed and self.auth.refresh(header):
                refreshed = True
                continue
            if resp.status_code == 429:
                time.sleep(float(resp.headers.get("Retry-After", 2 * attempt)))
                continue
            if resp.status_code >= 500 and attempt < MAX_RETRIES:
                time.sleep(2 * attempt)
                continue
            if resp.status_code >= 400:
                # Include the server's explanation (it usually names the missing permission).
                raise requests.HTTPError(
                    f"{resp.status_code} {resp.reason}: {resp.text[:600]}\n"
                    f"    request: GET {url}{'?' + urlencode(params) if params else ''}",
                    response=resp)
            return resp.json()
        raise RuntimeError(f"Giving up after {MAX_RETRIES} retries: {url}")

    def list_schemas(self) -> list[dict]:
        return self.get("/settings/schemas").get("items", [])

    def get_schema(self, schema_id: str) -> dict:
        return self.get(f"/settings/schemas/{schema_id}")

    def iter_objects(self, schema_id: str, fields: str):
        """Yield every settings object of a schema, following pagination."""
        params = {"schemaIds": schema_id, "fields": fields, "pageSize": 500}
        while True:
            data = self.get("/settings/objects", params=params)
            yield from data.get("items", [])
            next_key = data.get("nextPageKey")
            if not next_key:
                return
            # When nextPageKey is used, no other query params may be sent.
            params = {"nextPageKey": next_key}

    # Parameter sets for the first App Settings page, most informative first. A 400 on one
    # set makes the client try the next one; the working set is remembered.
    APP_PARAM_VARIANTS = (
        {"add-fields": "value,owner", "page-size": 500},
        {"add-fields": "value", "page-size": 500},
        {"add-fields": "value"},
    )

    def _first_app_page(self, schema_id: str):
        """Request the first page, trying parameter sets on a 400 and the next path on a 404.

        A 400 never moves on to another endpoint path: the path is right, the request is not.
        """
        first_error: requests.HTTPError | None = None
        for root in list(self.app_roots):
            rejected: list[str] = []
            not_found = False
            for idx in range(self._app_variant, len(self.APP_PARAM_VARIANTS)):
                variant = self.APP_PARAM_VARIANTS[idx]
                try:
                    data = self.get("/objects", params={"schema-id": schema_id, **variant}, root=root,
                                    extra_headers=app_context_header(schema_id))
                except requests.HTTPError as exc:
                    status = exc.response.status_code if exc.response is not None else None
                    first_error = first_error or exc
                    if status == 400:
                        rejected.append(f"  - {variant} -> {str(exc).splitlines()[0]}")
                        continue          # try simpler parameters
                    if status == 404:
                        not_found = True  # wrong path (or unknown schema): try the next path
                        break
                    raise
                # remember what worked
                self._app_variant = idx
                if root != self.app_roots[0]:
                    self.app_roots.remove(root)
                    self.app_roots.insert(0, root)
                return data
            if rejected and not not_found:
                raise requests.HTTPError(
                    f"400 Bad Request from {root}/objects for every parameter set tried:\n"
                    + "\n".join(rejected), response=first_error.response if first_error else None)
        if first_error is not None:
            raise first_error
        raise RuntimeError("No App Settings API endpoint configured.")

    def iter_app_schema_objects(self, schema_id: str, classic_fields: str):
        """Objects of an app:* schema: App Settings API first, classic Settings API as fallback."""
        gen = self.iter_app_objects(schema_id)
        try:
            first = next(gen)
        except StopIteration:
            return
        except requests.HTTPError as app_exc:
            try:
                yield from self.iter_objects(schema_id, classic_fields)
                return
            except requests.HTTPError as classic_exc:
                raise requests.HTTPError(
                    f"Could not read {schema_id} with either API.\n"
                    f"App Settings API:\n{app_exc}\n"
                    f"Classic Settings API (needs settings:objects:read):\n{classic_exc}",
                    response=classic_exc.response) from None
        yield first
        yield from gen

    def iter_app_objects(self, schema_id: str):
        """Yield objects of an app:* schema from the App Settings API.

        App settings objects have no scope; the owner is used as the grouping key instead.
        """
        data = self._first_app_page(schema_id)
        root = self.app_roots[0]
        while True:
            for item in data.get("items", []):
                owner = item.get("owner")
                if owner:
                    scope = "owner:" + owner.get("type", "all-users")
                    if owner.get("id"):
                        scope += "/" + owner["id"]
                else:
                    scope = "(app settings)"
                yield {**item, "scope": scope}
            next_key = data.get("nextPageKey")
            if not next_key:
                return
            # no other params allowed together with page-key
            data = self.get("/objects", params={"page-key": next_key}, root=root,
                            extra_headers=app_context_header(schema_id))


# --------------------------------------------------------------------------- #
# Schema walking (find list/set properties that define maxObjects)
# --------------------------------------------------------------------------- #
def _ref_name(node) -> str | None:
    """'#/types/Foo' -> 'Foo'; {'$ref': '#/types/Foo'} -> 'Foo'; anything else -> None."""
    if isinstance(node, dict):
        node = node.get("$ref")
    if isinstance(node, str) and node.startswith("#/"):
        return node.rsplit("/", 1)[-1]
    return None


def describe(prop: dict, types: dict):
    """Classify a property. Returns (kind, child_properties, item_property, ref_name)."""
    t = prop.get("type")
    ref = _ref_name(prop.get("$ref")) or _ref_name(t)
    if t in ("list", "set"):
        return "list", {}, prop.get("items") or {}, ref
    if ref and isinstance(types.get(ref), dict) and "properties" in types[ref]:
        return "object", types[ref]["properties"], {}, ref
    return "scalar", {}, {}, ref


def _join(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name


def static_list_limits(detail: dict) -> dict[str, int]:
    """Return {property path: maxObjects} for all list/set properties with a limit."""
    types = detail.get("types") or {}
    out: dict[str, int] = {}

    def visit(prop: dict, path: str, seen: frozenset):
        kind, props, item, ref = describe(prop, types)
        if kind == "list":
            if prop.get("maxObjects"):
                out[path] = prop["maxObjects"]
            visit(item, path + "[]", seen)
        elif kind == "object":
            if ref in seen:  # recursive type definition
                return
            for name, child in props.items():
                visit(child, _join(path, name), seen | {ref})

    for name, child in (detail.get("properties") or {}).items():
        visit(child, name, frozenset())
    return out


def measure_lists(value, detail: dict) -> dict[str, int]:
    """Return {property path: longest list length} for one settings object value."""
    types = detail.get("types") or {}
    acc: dict[str, int] = {}

    def visit(val, prop: dict, path: str):
        kind, props, item, _ = describe(prop, types)
        if kind == "list" and isinstance(val, list):
            acc[path] = max(acc.get(path, 0), len(val))
            for el in val:
                visit(el, item, path + "[]")
        elif kind == "object" and isinstance(val, dict):
            for name, child in props.items():
                if name in val:
                    visit(val[name], child, _join(path, name))

    if isinstance(value, dict):
        for name, child in (detail.get("properties") or {}).items():
            if name in value:
                visit(value[name], child, name)
    return acc


# --------------------------------------------------------------------------- #
# Per-schema inspection
# --------------------------------------------------------------------------- #
def make_row(schema_id, display, scope, limit, used, maximum, **extra) -> dict:
    return {
        "schemaId": schema_id,
        "displayName": display,
        "scope": scope,
        "limit": limit,
        "used": used,
        "max": maximum,
        "pct": round(used / maximum * 100, 1) if maximum else 0.0,
        **extra,
    }


def analyze(schema_id: str, display: str, detail: dict, objects) -> list[dict]:
    """Build result rows from a schema definition and an iterable of its objects."""
    schema_max = detail.get("maxObjects") if detail.get("multiObject") else None
    list_limits = static_list_limits(detail)
    if not schema_max and not list_limits:
        return []

    per_scope: Counter = Counter()
    list_usage: dict[tuple[str, str], int] = {}  # (scope, path) -> longest list

    for obj in objects:
        scope = obj.get("scope", "unknown")
        per_scope[scope] += 1
        if list_limits:
            for path, length in measure_lists(obj.get("value"), detail).items():
                key = (scope, path)
                if path in list_limits and length >= list_usage.get(key, -1):
                    list_usage[key] = length

    multi = bool(detail.get("multiObject"))
    scopes = sorted(per_scope) or ["(no objects)"]
    rows: list[dict] = []
    for scope in scopes:
        if schema_max:
            rows.append(make_row(schema_id, display, scope, OBJECTS_LIMIT_LABEL,
                                 per_scope.get(scope, 0), schema_max, multiObject=multi))
        for path, maximum in sorted(list_limits.items()):
            key = (scope, path)
            rows.append(make_row(schema_id, display, scope, path,
                                 list_usage.get(key, 0), maximum,
                                 multiObject=multi))
    return rows


def matches_object_mode(detail: dict, object_mode: str) -> bool:
    """object_mode: all | multi (multiObject schemas) | single (non-multiObject schemas)."""
    multi = bool(detail.get("multiObject"))
    return object_mode == "all" or (object_mode == "multi") == multi


def inspect_schema(client: DynatraceClient, summary: dict, object_mode: str = "all") -> list[dict]:
    return inspect_schema_ex(client, summary, object_mode)[1]


def inspect_schema_ex(client: DynatraceClient, summary: dict, object_mode: str = "all"):
    """Return (matched_object_mode, rows) for one schema."""
    schema_id = summary["schemaId"]
    detail = client.get_schema(schema_id)
    if not matches_object_mode(detail, object_mode):
        return False, []  # filtered out before any object calls are made
    display = detail.get("displayName") or summary.get("displayName", "")

    needs_values = bool(static_list_limits(detail))
    schema_max = detail.get("maxObjects") if detail.get("multiObject") else None
    if not needs_values and not schema_max:
        return True, []

    fields = "objectId,scope,value" if needs_values else "objectId,scope"
    if schema_id.startswith("app:") and client.app_roots:
        objects = client.iter_app_schema_objects(schema_id, fields)
    else:
        objects = client.iter_objects(schema_id, fields)
    return True, analyze(schema_id, display, detail, objects)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def select_schemas(schemas: list[dict], exact_ids: list[str], needles: list[str]) -> list[dict]:
    if exact_ids:
        wanted = {s.lower() for s in exact_ids}
        return [s for s in schemas if s["schemaId"].lower() in wanted]
    if needles:
        needles = [n.lower() for n in needles]
        return [
            s for s in schemas
            if any(n in s["schemaId"].lower() or n in (s.get("displayName") or "").lower()
                   for n in needles)
        ]
    return schemas


def print_table(rows: list[dict]) -> None:
    w_id = max(len("SCHEMA ID"), *(len(r["schemaId"]) for r in rows))
    w_scope = min(max(len("SCOPE"), *(len(r["scope"]) for r in rows)), 40)
    w_limit = min(max(len("LIMIT ON"), *(len(r["limit"]) for r in rows)), 40)
    header = (f"{'SCHEMA ID':<{w_id}}  {'SCOPE':<{w_scope}}  {'LIMIT ON':<{w_limit}}  "
              f"{'USED':>6}  {'MAX':>6}  {'%':>6}")
    print(header)
    print("-" * len(header))
    clip = lambda s, w: s if len(s) <= w else s[: w - 1] + "…"
    for r in rows:
        print(f"{r['schemaId']:<{w_id}}  {clip(r['scope'], w_scope):<{w_scope}}  "
              f"{clip(r['limit'], w_limit):<{w_limit}}  "
              f"{r['used']:>6}  {r['max']:>6}  {r['pct']:>6}")


def summarize(rows: list[dict], threshold: float) -> list[dict]:
    """Collapse per-scope rows into one row per (schema, limit)."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        groups.setdefault((r["schemaId"], r["limit"]), []).append(r)

    out = []
    for (schema_id, limit), items in groups.items():
        worst = max(items, key=lambda r: (r["pct"], r["used"]))
        real = [r for r in items if r["scope"] != "(no objects)"]
        out.append({
            "schemaId": schema_id,
            "displayName": items[0]["displayName"],
            "multiObject": items[0].get("multiObject", False),
            "limit": limit,
            "scopes": len(real),
            "max": worst["max"],
            "max_used": worst["used"],
            "pct": worst["pct"],
            "scope_at_max": worst["scope"],
            "scopes_at_or_above_threshold": sum(1 for r in real if r["pct"] >= threshold),
        })
    out.sort(key=lambda r: (-r["pct"], r["schemaId"], r["limit"]))
    return out


def print_summary_table(rows: list[dict], threshold: float) -> None:
    w_id = max(len("SCHEMA ID"), *(len(r["schemaId"]) for r in rows))
    w_limit = min(max(len("LIMIT ON"), *(len(r["limit"]) for r in rows)), 30)
    w_scope = min(max(len("SCOPE AT MAX"), *(len(r["scope_at_max"]) for r in rows)), 30)
    over = f">={threshold:g}%"
    header = (f"{'SCHEMA ID':<{w_id}}  {'LIMIT ON':<{w_limit}}  {'SCOPES':>6}  {'MAX':>6}  "
              f"{'MAX USED':>8}  {'%':>6}  {over:>7}  {'SCOPE AT MAX':<{w_scope}}")
    print(header)
    print("-" * len(header))
    clip = lambda x, w: x if len(x) <= w else x[: w - 1] + "…"
    for r in rows:
        print(f"{r['schemaId']:<{w_id}}  {clip(r['limit'], w_limit):<{w_limit}}  {r['scopes']:>6}  "
              f"{r['max']:>6}  {r['max_used']:>8}  {r['pct']:>6}  "
              f"{r['scopes_at_or_above_threshold']:>7}  {clip(r['scope_at_max'], w_scope):<{w_scope}}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--schema-id", action="append", default=[],
                        help="Exact schema ID, e.g. app:dynatrace.launcher:home.launchpad (repeatable)")
    parser.add_argument("--filter", action="append", default=[],
                        help="Substring of schema ID or display name (repeatable, case-insensitive). "
                             "Ignored if --schema-id is given.")
    parser.add_argument("--min-pct", type=float, default=0.0,
                        help="Only show rows at or above this utilization percentage")
    parser.add_argument("--workers", type=int, default=5, help="Parallel requests (default 5)")
    parser.add_argument("--csv", metavar="FILE", help="Also write results to a CSV file")
    parser.add_argument("--object-mode", choices=["all", "multi", "single"], default="all",
                        help="Filter by schema type: multi = multiObject schemas (many objects per scope), "
                             "single = non-multiObject schemas (one object per scope), all = both (default)")
    parser.add_argument("--summary", action="store_true",
                        help="One row per schema and limit (scope count, highest utilization, scope at the "
                             "maximum) instead of one row per scope. Applies to the table and the CSV.")
    parser.add_argument("--threshold", type=float, default=80.0,
                        help="Utilization %% used for the 'scopes at or above threshold' column of --summary "
                             "(default 80)")
    parser.add_argument("--auth", choices=["auto", "token", "platform-token", "browser"], default="auto",
                        help="auto (default): API token if DT_API_TOKEN is set, else platform token if "
                             "DT_PLATFORM_TOKEN is set, else browser login")
    parser.add_argument("--dump-schema", action="store_true",
                        help="Print the raw schema definition(s) of the selected schema(s) and exit "
                             "(useful to see where a limit is defined)")
    args = parser.parse_args()

    env_url = os.environ.get("DT_ENV_URL")
    if not env_url:
        print("Set the DT_ENV_URL environment variable (or add it to a .env file).", file=sys.stderr)
        return 1

    auth, api_root, app_roots = build_auth(args.auth, env_url)
    if isinstance(auth, OAuthBrowserAuth):
        try:
            auth.login()  # redirects you to the Dynatrace login; continues after success
        except (RuntimeError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 1

    client = DynatraceClient(api_root, auth, app_roots)

    try:
        schemas = select_schemas(client.list_schemas(), args.schema_id, args.filter)
    except requests.HTTPError as exc:
        print(f"Failed to list schemas: {exc}", file=sys.stderr)
        return 1

    if not schemas:
        print("No schema matched. Check the ID / filter.", file=sys.stderr)
        return 1

    # Skip schemas the token cannot read objects for, instead of one 403 per schema.
    granted = set(getattr(auth, "granted_scope", "").split())
    if granted and not args.dump_schema:
        def readable(sid: str) -> bool:
            if sid.startswith("app:") and client.app_roots:  # either API can read app:* objects
                return "app-settings:objects:read" in granted or "settings:objects:read" in granted
            return "settings:objects:read" in granted
        skipped = [x for x in schemas if not readable(x["schemaId"])]
        if skipped:
            print(f"Skipping {len(skipped)} schema(s): the token lacks the scope needed to read their "
                  f"objects (granted: {' '.join(sorted(granted))}).\n"
                  "  builtin:* schemas need settings:objects:read, app:* schemas need "
                  "app-settings:objects:read.", file=sys.stderr)
            schemas = [x for x in schemas if readable(x["schemaId"])]
            if not schemas:
                return 1

    if args.dump_schema:
        for s in schemas:
            print(json.dumps(client.get_schema(s["schemaId"]), indent=2))
        return 0

    scope_text = "whole schema list" if not (args.schema_id or args.filter) else "selected schemas"
    if args.object_mode != "all":
        scope_text += ", " + ("multiObject only" if args.object_mode == "multi" else "non-multiObject only")
    print(f"Scanning {len(schemas)} schema(s) ({scope_text})...", file=sys.stderr)

    rows: list[dict] = []
    failed: list[tuple[str, str]] = []
    matched_mode = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(inspect_schema_ex, client, s, args.object_mode): s["schemaId"] for s in schemas}
        for done, future in enumerate(as_completed(futures), start=1):
            try:
                matched, schema_rows = future.result()
                matched_mode += matched
                rows.extend(schema_rows)
            except Exception as exc:  # keep going if one schema fails
                failed.append((futures[future], str(exc)))
                print(f"  ! {futures[future]}: {exc}", file=sys.stderr)
            if done % 25 == 0 or done == len(schemas):
                print(f"  {done}/{len(schemas)} schemas checked", file=sys.stderr)

    with_limits = len({r["schemaId"] for r in rows})
    kind = {"all": "", "multi": " multiObject", "single": " non-multiObject"}[args.object_mode]
    print(f"Done: {with_limits} of {matched_mode}{kind} schemas define a limit "
          f"({len(schemas)} scanned, {len(rows)} rows)"
          f"{f', {len(failed)} failed' if failed else ''}.", file=sys.stderr)

    if args.summary:
        # Summarize all scopes first, then apply --min-pct to the highest utilization per schema.
        rows = [r for r in summarize(rows, args.threshold) if r["pct"] >= args.min_pct]
    else:
        rows = [r for r in rows if r["pct"] >= args.min_pct]
        rows.sort(key=lambda r: (-r["pct"], r["schemaId"], r["scope"], r["limit"]))

    if not rows:
        print("No limits found for the selected schema(s). "
              "Re-run with --dump-schema to see how the schema defines its limits.")
        return 0

    if args.summary:
        print_summary_table(rows, args.threshold)
        fieldnames = ["schemaId", "displayName", "multiObject", "limit", "scopes", "max", "max_used", "pct",
                      "scope_at_max", "scopes_at_or_above_threshold"]
    else:
        print_table(rows)
        fieldnames = ["schemaId", "displayName", "multiObject", "scope", "limit", "used", "max", "pct"]

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        print(f"\nWrote {len(rows)} rows to {args.csv}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())