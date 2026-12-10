"""Browser SSO — the OIDC authorization-code flow (fleet decision D22, 2026-10).

Vendored into SQLhandler as a DELIBERATE COPY (the same fork-family posture
as ``oidc_identity.py`` — see reconcile_exceptions.json): SQLhandler's OIDC
env prefix is ``SQLHANDLER_OIDC_*`` (chart convention), not the fleet's
``RAG_OIDC_*``, and its ``oidc_identity`` sibling is the registry-free
fork.  The flow logic itself is UNCHANGED — the sibling-import shim below
resolves ``oidc_identity`` inside this package, so the D21 verification
machinery used at the callback is exactly the fork's.

The D22 contract, identical to RAG's deployment (the ``ua`` client on the
UA realm, ``pcai-sso`` HttpOnly cookie): ``GET /oauth/login`` redirects the
browser to the realm's authorization endpoint; ``GET /oauth/oidc/callback``
exchanges the code for tokens (form POST to the token endpoint), verifies
the access token with the EXACT D21 machinery (RS256/JWKS, iss/aud/exp —
no new trust), and sets an HttpOnly cookie carrying the access token.  The
identity ladder then treats that cookie as ONE MORE presented credential —
the LOWEST-priority envelope (an explicit key or Bearer always wins) — so
SSO sessions resolve through the same fail-closed ladder, binding the
VERIFIED ``preferred_username`` as the subject (what the header rung
cannot know — it sees only the IdP ``sub`` UUID).

Env (the SQLHANDLER_ prefix, mirroring RAG's names exactly):

* ``SQLHANDLER_OIDC_SSO_ENABLED``            — flag; inert without the rest
* ``SQLHANDLER_OIDC_SSO_CLIENT_ID``          — default ``ua``
* ``SQLHANDLER_OIDC_SSO_CLIENT_SECRET``      — required
* ``SQLHANDLER_OIDC_SSO_REDIRECT_URI``       — required (the /oauth/oidc/callback URL)
* ``SQLHANDLER_OIDC_SSO_PROVIDER_URL``       — discovery (default: issuer/.well-known)
* ``SQLHANDLER_OIDC_SSO_SCOPES``             — default ``openid profile email``
* ``SQLHANDLER_OIDC_SSO_COOKIE_NAME``        — default ``pcai-sso``
* ``SQLHANDLER_OIDC_SSO_COOKIE_MAX_AGE``     — default 43200 (token-exp capped)
* ``SQLHANDLER_OIDC_SSO_COOKIE_SECURE``      — default true (non-https opt-out)
* ``SQLHANDLER_OIDC_SSO_FETCH_TIMEOUT_SECONDS`` — default 8 (exchange) / 3 (discovery)

Design notes (unchanged from the shared module):

* **Stateless across replicas**: the CSRF ``state`` rides a short-lived
  HttpOnly cookie (no server-side session store), and the session itself
  is the token cookie — any pod can serve any request. A process-local
  used-state set makes one state single-use per replica (best-effort
  replay protection; the IdP's single-use code is the real backstop).
* **In-cluster provider**: point discovery at the in-cluster Keycloak
  service (plain HTTP) — the external https issuer URL is CLAIM-COMPARED
  only, never fetched, so the platform-CA TLS gap cannot break sign-in.
* **Transport policy** (AEGIS 2026-12-10 findings 35/36/38/39/50): every
  endpoint we fetch or POST a secret to must be https; plain http is
  tolerated ONLY for a loopback/in-cluster host or under the explicit
  ``SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS`` opt-in. The discovery
  document must claim the configured issuer (its endpoints decide where
  the client secret and the authorization code go), and redirects are
  never followed. A configured-but-unusable ``REMOTE_CA_BUNDLE`` refuses
  the fetch instead of silently trusting the system store.
* **No token material in logs or pages**: the cookie is HttpOnly, Secure
  by default and SameSite=Lax; its lifetime is capped by the token's own
  ``exp``; errors are reason-coded. (The raw token IS the cookie value —
  the residual in the AEGIS report for finding 42.)
* **Inert by default**: without the flag + secret + redirect + issuer,
  every route 404s and no cookie is ever accepted.

Shared from pcai_utils (vendored copy of the fleet D22 module); stdlib-only;
it never logs token material.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)


def _sibling(mod_name: str):
    """Import the sibling OIDC module from wherever THIS file was imported.

    In SQLhandler this file lives at ``src/sqlhandler/`` beside the vendored
    ``oidc_identity.py`` fork — resolve against ``__package__`` first, then
    fall back to a bare import from this file's own directory (the
    pcai_utils-native layout, kept so the file can rejoin the mesh later).
    """
    import importlib as _importlib
    import sys as _sys
    from pathlib import Path as _Path

    if __package__:
        try:
            return _importlib.import_module(f"{__package__}.{mod_name}")
        except ImportError:
            pass
    here = str(_Path(__file__).resolve().parent)
    if here not in _sys.path:
        _sys.path.insert(0, here)
    return _importlib.import_module(mod_name)


ENABLED_ENV = "SQLHANDLER_OIDC_SSO_ENABLED"
CLIENT_ID_ENV = "SQLHANDLER_OIDC_SSO_CLIENT_ID"
# nosemgrep: AEGIS-SAST-015 — env-var NAME, not a credential
CLIENT_SECRET_ENV = "SQLHANDLER_OIDC_SSO_CLIENT_SECRET"  # secret-scan:allow (env var NAME, not a secret)
REDIRECT_URI_ENV = "SQLHANDLER_OIDC_SSO_REDIRECT_URI"
PROVIDER_URL_ENV = "SQLHANDLER_OIDC_SSO_PROVIDER_URL"
AUTHZ_ENDPOINT_ENV = "SQLHANDLER_OIDC_SSO_AUTHORIZATION_ENDPOINT"
# nosemgrep: AEGIS-SAST-015 — env-var NAME, not a credential
TOKEN_ENDPOINT_ENV = "SQLHANDLER_OIDC_SSO_TOKEN_ENDPOINT"  # secret-scan:allow (env var NAME, not a secret)
SCOPES_ENV = "SQLHANDLER_OIDC_SSO_SCOPES"
COOKIE_NAME_ENV = "SQLHANDLER_OIDC_SSO_COOKIE_NAME"
COOKIE_MAX_AGE_ENV = "SQLHANDLER_OIDC_SSO_COOKIE_MAX_AGE"
COOKIE_SECURE_ENV = "SQLHANDLER_OIDC_SSO_COOKIE_SECURE"
FETCH_TIMEOUT_ENV = "SQLHANDLER_OIDC_SSO_FETCH_TIMEOUT_SECONDS"
#: Opt-in for a plain-HTTP endpoint OUTSIDE the loopback/in-cluster
#: allowlist. Off by default: a discovery document is attacker-influenced
#: data, and a plain-http token endpoint would hand it the client secret.
ALLOW_INSECURE_ENDPOINTS_ENV = "SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS"

DEFAULT_CLIENT_ID = "ua"
DEFAULT_SCOPES = "openid profile email"
DEFAULT_COOKIE_NAME = "pcai-sso"
DEFAULT_COOKIE_MAX_AGE = 43200  # 12 h — capped by the token's own exp anyway
STATE_COOKIE_SUFFIX = "-state"
STATE_MAX_AGE = 600  # 10 min to complete the round trip
#: Best-effort single-use guard for cookie states consumed on THIS replica
#: (a bounded map; the IdP's single-use authorization code is the real
#: backstop, which is why the flow stays stateless across replicas).
_USED_STATES_TTL = 1800.0
_USED_STATES_MAX = 4096
_used_states: dict[str, float] = {}
_used_states_lock = threading.Lock()

_TRUE = ("1", "true", "yes")

# Well-known discovery cache (per URL): stamp → endpoints, plus a negative
# cache so a down IdP is not hammered per request (the D21 JWKS pattern).
_discovery_lock = threading.Lock()
_discovery_cache: dict[str, tuple[float, dict]] = {}
_discovery_negative: dict[str, float] = {}
#: URLs with a discovery fetch IN FLIGHT: concurrent callers serve the stale
#: copy (or decline) instead of queueing behind one round-trip (the
#: _jwks_keys pattern; the lock is never held across the network call).
_discovery_fetching: set[str] = set()
_DISCOVERY_TTL = 3600.0
_DISCOVERY_NEGATIVE_TTL = 60.0
_DISCOVERY_MAX_BYTES = 1_048_576


def _env_str(name: str) -> str:
    return os.environ.get(name, "").strip()


def _env_float(name: str, default: float) -> float:
    raw = _env_str(name)
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


def _flag_set() -> bool:
    return _env_str(ENABLED_ENV).lower() in _TRUE


_INSECURE_WARNED = False


def _allow_insecure_endpoints() -> bool:
    """Operator opt-in for a plain-HTTP endpoint outside the allowlist.

    One loud WARNING per process the first time the escape is used: the
    secret/JWKS/discovery content is sniffable and substitutable on the
    wire, which is exactly what the default policy refuses.
    """
    global _INSECURE_WARNED
    if _env_str(ALLOW_INSECURE_ENDPOINTS_ENV).lower() not in _TRUE:
        return False
    if not _INSECURE_WARNED:
        _INSECURE_WARNED = True
        logger.warning(
            "%s=1 — plain-HTTP OIDC endpoints are permitted: the client secret, the "
            "discovery document and the JWKS can be sniffed or substituted on the network",
            ALLOW_INSECURE_ENDPOINTS_ENV,
        )
    return True


def _is_loopback_or_in_cluster(host: str) -> bool:
    """Loopback literals + the in-cluster name shapes this deployment documents.

    Name-only on purpose (NO DNS resolution): the transport policy must not
    be steerable by whoever answers DNS for an otherwise-public name.
    """
    import ipaddress

    host = (host or "").strip().lower()
    if not host:
        return False
    if host == "localhost" or host.endswith((".svc", ".svc.cluster.local", ".local")):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def transport_allowed(url: str) -> bool:
    """Transport policy for every endpoint we fetch or POST a secret to.

    https is REQUIRED. Plain http is tolerated ONLY for a loopback or
    in-cluster host (the documented in-cluster Keycloak deployment, and the
    test suite's loopback servers) or under the explicit
    ``SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS`` opt-in. Without this, a
    hijacked discovery response could point the code exchange at a
    plain-http attacker endpoint, handing over the client secret and the
    authorization code (AEGIS 2026-12-10 findings 35/36). ``oidc_identity``
    carries the same policy for the JWKS fetch.
    """
    parsed = urllib.parse.urlparse(str(url or ""))
    scheme = (parsed.scheme or "").lower()
    if scheme == "https":
        return True
    if scheme != "http":
        return False
    return _is_loopback_or_in_cluster(parsed.hostname or "") or _allow_insecure_endpoints()


def _endpoint_label(url: str) -> str:
    """``scheme://host[:port]`` for a log/error line — never userinfo or path."""
    parsed = urllib.parse.urlparse(str(url or ""))
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme or '(none)'}://{host}{port}" if host else (parsed.scheme or "(none)")


def client_id() -> str:
    return _env_str(CLIENT_ID_ENV) or DEFAULT_CLIENT_ID


def scopes() -> str:
    return _env_str(SCOPES_ENV) or DEFAULT_SCOPES


def cookie_name() -> str:
    return _env_str(COOKIE_NAME_ENV) or DEFAULT_COOKIE_NAME


def state_cookie_name() -> str:
    return cookie_name() + STATE_COOKIE_SUFFIX


def cookie_secure() -> bool:
    return _env_str(COOKIE_SECURE_ENV).lower() not in ("0", "false", "no")


def cookie_max_age() -> int:
    raw = _env_str(COOKIE_MAX_AGE_ENV)
    try:
        val = int(raw) if raw else DEFAULT_COOKIE_MAX_AGE
    except ValueError:
        return DEFAULT_COOKIE_MAX_AGE
    return val if val > 0 else DEFAULT_COOKIE_MAX_AGE


def redirect_uri() -> str:
    return _env_str(REDIRECT_URI_ENV)


def sso_enabled() -> bool:
    """True when the SSO flow is fully configured and usable.

    Requires: the flag, a client secret, a redirect URI, AND the D21 OIDC
    resolver (issuer) — the callback verifies the token with that machinery,
    so SSO without it is meaningless.  Read per request; a config change
    needs no restart.
    """
    if not _flag_set():
        return False
    oidc_identity = _sibling("oidc_identity")

    return bool(_env_str(CLIENT_SECRET_ENV)) and bool(redirect_uri()) and oidc_identity.oidc_enabled()


def warn_if_misconfigured(server_label: str) -> bool:
    """Loud one-shot startup warning: the flag is set but SSO is unusable.

    Returns True when ``SQLHANDLER_OIDC_SSO_ENABLED`` is set without the rest of
    the configuration (mirrors ``oidc_identity.warn_if_misconfigured``).
    """
    if not _flag_set() or sso_enabled():
        return False
    oidc_identity = _sibling("oidc_identity")

    missing = []
    if not _env_str(CLIENT_SECRET_ENV):
        missing.append(CLIENT_SECRET_ENV)
    if not redirect_uri():
        missing.append(REDIRECT_URI_ENV)
    if not oidc_identity.oidc_enabled():
        missing.append("SQLHANDLER_OIDC_ISSUER (the D21 resolver verifies the tokens)")
    line = "=" * 72
    print(line)
    print(f"WARNING: {ENABLED_ENV} is set but SSO is INERT — missing: {', '.join(missing)}")
    print(f"  {server_label} will NOT serve /oauth/* and no SSO cookie is accepted.")
    print("  Complete the values (see README § Browser SSO) or clear the flag.")
    print(line)
    return True


# ---------------------------------------------------------------------------
# Provider endpoints (well-known discovery, cached)
# ---------------------------------------------------------------------------


def _provider_url() -> str:
    explicit = _env_str(PROVIDER_URL_ENV)
    if explicit:
        return explicit

    issuer = _env_str("SQLHANDLER_OIDC_ISSUER")
    return f"{issuer.rstrip('/')}/.well-known/openid-configuration" if issuer else ""


def _require_issuer_match(payload: dict) -> None:
    """The document MUST claim the configured issuer (finding 36).

    ``provider_config`` hands these endpoints to a flow that POSTs the
    client secret and the browser's authorization code to them, so a
    hijacked/spoofed discovery response would redirect the exchange to an
    attacker endpoint. OIDC discovery has to claim an issuer anyway; a
    trailing-slash difference is normalised (both spellings name the same
    issuer). SSO is inert without the D21 issuer, so an unset issuer skips
    the check (the caller's own :func:`sso_enabled` gate).
    """
    expected = _env_str("SQLHANDLER_OIDC_ISSUER").rstrip("/")
    if not expected:
        return
    claimed = payload.get("issuer")
    if not isinstance(claimed, str) or claimed.rstrip("/") != expected:
        raise ValueError(
            "discovery document issuer does not match SQLHANDLER_OIDC_ISSUER "
            f"(claimed {str(claimed)[:120]!r})"
        )


def _require_endpoint_transport(url: str, label: str) -> None:
    """A discovered endpoint must satisfy the transport policy before use."""
    if not transport_allowed(url):
        raise ValueError(
            f"discovery document {label} refused ({_endpoint_label(url)}): https is "
            f"required except for a loopback/in-cluster host or {ALLOW_INSECURE_ENDPOINTS_ENV}=1"
        )


def _fetch_discovery(url: str, timeout: float) -> dict:
    """Fetch + validate one well-known discovery document (raises on failure).

    The URL itself must satisfy the transport policy, the document must
    claim the configured issuer, and BOTH endpoints it names must be
    https (finding 36). Redirects are refused by :func:`_urlopen`.
    """
    if not transport_allowed(url):
        raise ValueError(
            f"discovery URL refused ({_endpoint_label(url)}): https is required except "
            f"for a loopback/in-cluster host or {ALLOW_INSECURE_ENDPOINTS_ENV}=1"
        )
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "multimodal-rag"})
    with _urlopen(req, timeout=timeout) as resp:
        payload = json.loads(_read_capped(resp, _DISCOVERY_MAX_BYTES).decode("utf-8"))
    if not isinstance(payload, dict):
        raise TypeError("discovery document is not a JSON object")
    authz_endpoint, token_endpoint = payload.get("authorization_endpoint"), payload.get("token_endpoint")
    if not authz_endpoint or not token_endpoint:
        raise ValueError("discovery document lacks the authorization/token endpoints")
    _require_issuer_match(payload)
    _require_endpoint_transport(str(authz_endpoint), "authorization_endpoint")
    _require_endpoint_transport(str(token_endpoint), "token_endpoint")
    return payload


# ---------------------------------------------------------------------------
# Ambient-proxy isolation (D22 hotfix, 2026-10): PCAI pods routinely inherit
# HTTP_PROXY/HTTPS_PROXY (the platform sets them fleet-wide — the DSH pod's
# env proves it), and urllib honours them for http:// URLs — routing
# IN-CLUSTER IdP calls through the corporate proxy, which times out (the
# observed "code exchange failed (URLError: <urlopen error timed out>)"
# loop).  Fix: for private/loopback targets, bypass proxies entirely via a
# no-proxy opener.  Public hosts keep the default behavior (their proxy may
# be REQUIRED for egress).
def _is_private_target(host: str) -> bool:
    import ipaddress
    import socket

    host = (host or "").strip().lower()
    if not host:
        return False
    if host == "localhost" or host.endswith((".svc", ".svc.cluster.local", ".local")):
        return True
    try:
        # This resolution only PICKS THE PROXY (bypass vs ambient); the fetch
        # itself is TLS-verified and refuses redirects, so a rebinding answer
        # cannot become a trusted plaintext read. Residual: an IP-pinned
        # connect needs a custom HTTPS handler (reported, out of scope here).
        # nosemgrep: AEGIS-LLM-005 - resolution picks the proxy only; fetch is TLS-verified
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        try:
            addr = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback:
            return True
    return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (AEGIS 2026-12-10 finding 39).

    A discovery/token URL is a trust anchor. urllib's default opener follows
    3xx redirects, so a compromised/attacker-influenced endpoint could
    bounce the fetch to ``http://169.254.169.254/`` or an in-cluster
    service — a host the transport/proxy policy never saw. Returning None
    makes the 3xx surface as an HTTPError, which every caller treats as a
    failed fetch (fail closed).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ssl_context_for(ca_bundle: str):
    """A verified SSL context trusting ONLY *ca_bundle*; refuses to fall back.

    A configured-but-unusable bundle used to be swallowed and the fetch
    continued against the system trust store, silently dropping the
    operator's pinning (AEGIS 2026-12-10 finding 50): a private-CA
    deployment then accepts any publicly-issued certificate for the issuer
    host. Refusing is the fail-closed behaviour this module already promises.
    """
    import ssl

    try:
        return ssl.create_default_context(cafile=ca_bundle)
    except Exception as exc:
        raise RuntimeError(
            f"REMOTE_CA_BUNDLE {ca_bundle!r} could not be loaded "
            f"({type(exc).__name__}: {exc}) — refusing the fetch instead of "
            "silently trusting the system store"
        ) from exc


def _read_capped(resp, limit: int) -> bytes:
    """Read at most *limit* bytes; refuse a larger body (no silent truncation)."""
    body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"response body exceeds the {limit}-byte cap")
    return body


def _urlopen(req, timeout: float):
    """urllib.urlopen with ambient-proxy isolation, TLS trust and NO redirects.

    Three layers:

    * **No redirects** (:class:`_NoRedirectHandler`): a 3xx would re-enter
      the network at a host/scheme the policy never checked (finding 39).
    * **Private targets** (in-cluster .svc / RFC1918 / loopback): bypass any
      ambient proxy (a fleet-wide HTTP_PROXY must never carry in-cluster
      calls) and, for https, trust ``REMOTE_CA_BUNDLE`` — the platform's
      private CA — via a dedicated SSL context (verified handshake, still
      verified: no verification relaxation; an unusable bundle REFUSES the
      fetch, finding 50).
    * **Public targets**: the default opener (ambient proxy allowed — egress
      may require it), same REMOTE_CA_BUNDLE trust when configured.
    """
    target = urllib.parse.urlparse(req.full_url).hostname or ""
    ca_bundle = _env_str("REMOTE_CA_BUNDLE")
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if req.full_url.lower().startswith("https://") and ca_bundle:
        handlers.append(urllib.request.HTTPSHandler(context=_ssl_context_for(ca_bundle)))
    if _is_private_target(target):
        handlers.insert(0, urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)


def provider_config() -> tuple[str, str] | None:
    """``(authorization_endpoint, token_endpoint)`` — env overrides win, then
    the cached well-known document.  ``None`` = unavailable (fail closed).

    Network/parse failures arm a short negative cache so a down IdP sees at
    most one attempt per window per replica. The fetch runs OUTSIDE
    ``_discovery_lock`` with a ``_discovery_fetching`` stampede marker (the
    ``_jwks_keys`` pattern): a slow/hanging IdP can no longer serialize every
    /oauth/login and callback behind one round-trip (audit 2026-11-12 P3).
    """
    authz_env, token_env = _env_str(AUTHZ_ENDPOINT_ENV), _env_str(TOKEN_ENDPOINT_ENV)
    if authz_env and token_env:
        return authz_env, token_env
    url = _provider_url()
    if not url:
        return None
    now = time.time()
    doc: dict | None = None
    fetch = False
    with _discovery_lock:
        cached = _discovery_cache.get(url)
        if cached and (now - cached[0]) < _DISCOVERY_TTL:
            doc = cached[1]
        else:
            negative_until = _discovery_negative.get(url)
            if negative_until and now < negative_until:
                return None
            if url in _discovery_fetching:
                # Another thread is already fetching: serve the STALE copy (or
                # decline) instead of blocking every login behind one
                # round-trip. The lock is NEVER held across the network call.
                if cached is None:
                    return None
                doc = cached[1]
            else:
                _discovery_fetching.add(url)
                fetch = True
    if fetch:
        try:
            doc = _fetch_discovery(url, _env_float(FETCH_TIMEOUT_ENV, 3.0))
        except Exception as exc:
            with _discovery_lock:
                _discovery_negative[url] = time.time() + _DISCOVERY_NEGATIVE_TTL
            logger.warning(
                "OIDC SSO discovery fetch failed (%s: %s) — /oauth/* briefly unavailable",
                type(exc).__name__,
                exc,
            )
            return None
        finally:
            # Always release the stampede marker (even on BaseException).
            with _discovery_lock:
                _discovery_fetching.discard(url)
        with _discovery_lock:
            _discovery_negative.pop(url, None)
            _discovery_cache[url] = (time.time(), doc)
    if doc is None:  # defensive: every path above either set it or returned
        return None
    return (
        authz_env or str(doc["authorization_endpoint"]),
        token_env or str(doc["token_endpoint"]),
    )


# ---------------------------------------------------------------------------
# Flow helpers (URL building, code exchange, cookie attributes)
# ---------------------------------------------------------------------------


def build_authorization_url(state: str) -> str | None:
    """The realm authorization URL for one login attempt (``None`` = inert).

    A plain-http authorization endpoint off the loopback/in-cluster
    allowlist is refused: the browser would carry the CSRF state (and then
    the authorization code) over cleartext (finding 35/36 transport policy).
    """
    cfg = provider_config()
    if not cfg:
        return None
    if not transport_allowed(cfg[0]):
        logger.warning(
            "OIDC SSO authorization endpoint refused (%s): https is required except for "
            "a loopback/in-cluster host or %s=1",
            _endpoint_label(cfg[0]),
            ALLOW_INSECURE_ENDPOINTS_ENV,
        )
        return None
    params = urllib.parse.urlencode(
        {
            "client_id": client_id(),
            "redirect_uri": redirect_uri(),
            "response_type": "code",
            "scope": scopes(),
            "state": state,
        }
    )
    return f"{cfg[0]}?{params}"


def exchange_code(code: str) -> dict | None:
    """Exchange one authorization code at the token endpoint (form POST).

    Returns the parsed token response (``access_token`` / ``expires_in`` /
    ``id_token``) or ``None`` on ANY failure (fail closed).  The response is
    never logged.
    """
    cfg = provider_config()
    if not cfg or not code:
        return None
    if not transport_allowed(cfg[1]):
        # The client secret must never leave over plain http to a host whose
        # certificate cannot authenticate it (AEGIS 2026-12-10 finding 35).
        logger.warning(
            "OIDC SSO token endpoint refused (%s): https is required except for a "
            "loopback/in-cluster host or %s=1 — the client secret is never sent",
            _endpoint_label(cfg[1]),
            ALLOW_INSECURE_ENDPOINTS_ENV,
        )
        return None
    data = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri(),
            "client_id": client_id(),
            "client_secret": _env_str(CLIENT_SECRET_ENV),
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        cfg[1],
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "multimodal-rag",
        },
        method="POST",
    )
    try:
        with _urlopen(req, timeout=_env_float(FETCH_TIMEOUT_ENV, 8.0)) as resp:
            payload = json.loads(_read_capped(resp, _DISCOVERY_MAX_BYTES).decode("utf-8"))
    except Exception as exc:
        logger.warning("OIDC SSO code exchange failed (%s: %s)", type(exc).__name__, exc)
        return None
    if not isinstance(payload, dict) or not payload.get("access_token"):
        logger.warning("OIDC SSO code exchange returned no access_token")
        return None
    return payload


def cookie_max_age_for(token: str) -> int:
    """The session cookie's max-age: the token's own remaining life, capped
    by the configured ceiling (a cookie outliving its token is useless)."""
    oidc_identity = _sibling("oidc_identity")

    cap = cookie_max_age()
    try:
        claims = oidc_identity.verify_and_decode(token)
    except Exception:
        return cap
    if not claims:
        return cap
    exp = claims.get("exp")
    if isinstance(exp, (int, float)):
        return max(60, min(cap, int(exp - time.time())))
    return cap


def new_state() -> str:
    import secrets

    return secrets.token_urlsafe(24)


# The compare is constant-time over digests, the callback clears the state
# cookie below, and this replica now refuses an already-consumed state.
def state_matches(cookie_state: str, query_state: str) -> bool:
    """Constant-time CSRF check + best-effort single-use (finding 54).

    The callback's ``state`` must equal the one the login attempt planted.
    Both empty → no match (fail closed). The comparison is constant-time
    over digests, and a state this replica has ALREADY consumed is refused:
    the callback clears the state cookie, and this guard covers the window
    before the browser applies that Set-Cookie (a sibling-service cookie
    planted for a replay stops being usable after one callback).
    """
    if not cookie_state or not query_state:
        return False
    import hmac

    cookie_digest = hashlib.sha256(cookie_state.encode()).hexdigest()
    query_digest = hashlib.sha256(query_state.encode()).hexdigest()
    # nosemgrep: AEGIS-LLM-002 - constant-time digest compare; no plain compare
    if not hmac.compare_digest(cookie_digest, query_digest):
        return False
    now = time.time()
    with _used_states_lock:
        if len(_used_states) >= _USED_STATES_MAX:
            _used_states.clear()  # bounded memory; replay protection is best-effort
        else:
            for stale in [k for k, exp in _used_states.items() if exp <= now]:
                del _used_states[stale]
        if cookie_digest in _used_states:
            return False
        _used_states[cookie_digest] = now + _USED_STATES_TTL
    return True


def safe_next_path(raw: str) -> str:
    """Only same-site absolute paths may be a post-login redirect target
    (an open redirect would launder the auth code).  Everything else → /."""
    if raw.startswith("/") and not raw.startswith("//") and "\\" not in raw:
        return raw
    return "/"
