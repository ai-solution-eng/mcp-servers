"""OIDC bearer-JWT verification for SQLhandler (vendored from MultimodalRAG).

Source: ``MultimodalRAG/src/multimodal_rag/utils/oidc_identity.py`` (fleet
decision D21 / RAG v5.2.0). Vendored (not hardlink-meshed) because
SQLhandler is a standalone deployment; the verification core is preserved
byte-for-byte in behavior:

* RS256 ONLY — ``none`` and the ``HS*`` family are refused outright (the
  classic alg-confusion guard: a JWKS public key must never be abused as an
  HMAC secret);
* ``iss`` equality, ``exp``/``nbf`` with clock-skew leeway, and audience
  validation: ``aud`` must contain the configured audience and, when
  present, ``azp`` must equal it too (``azp`` is additional, never a
  substitute - audit 2026-11-12 P3);
* the JWKS is fetched with stdlib urllib, TLS verification ALWAYS ON
  (``REMOTE_CA_BUNDLE`` may point at a platform CA bundle — a dedicated SSL
  context trusts it, never disables verification; a configured-but-unusable
  bundle REFUSES the fetch instead of silently trusting the system store,
  AEGIS 2026-12-10 finding 50), cached under a lock with
  a TTL; the fetch itself happens OUTSIDE the lock (a module-level
  ``_jwks_fetching`` set keeps concurrent callers from stampeding, and
  nobody holds the lock across a network round-trip); a failed fetch arms a
  60 s negative cache so a down IdP cannot be hammered per request; an
  unknown ``kid`` forces ONE immediate refetch so signing-key rotation is
  picked up without waiting out the TTL — RATE LIMITED to at most one forced
  refetch per ``SQLHANDLER_JWKS_FORCE_MIN_INTERVAL`` seconds per URL
  (default 60), so unauthenticated garbage tokens with random ``kid``\\ s
  cannot drive one serialized outbound fetch per request;
* in-cluster proxy isolation: ``*.svc`` / ``*.svc.cluster.local`` /
  ``*.local`` / ``localhost`` JWKS hosts bypass any ambient proxy;
* transport policy (AEGIS 2026-12-10 findings 38/39): the JWKS URL must be
  https — plain http is tolerated ONLY for a loopback/in-cluster host (the
  chart-documented in-cluster ``http://...svc`` endpoint) or under an
  explicit ``SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS`` opt-in — and HTTP
  redirects are never followed: a 3xx would silently re-enter the network
  at a host/scheme no policy had checked;
* every failure returns ``None`` (fail-closed) and logs a short reason code
  at DEBUG (no token material, no per-request log spam);
* there is deliberately NO OIDC discovery and NO caching of verification
  RESULTS — only the JWKS document is cached (same as RAG).

Env mapping (RAG -> SQLhandler; read PER REQUEST, a config change needs no
restart — the fleet grep should find both spellings in this one docstring):

* ``RAG_OIDC_ENABLED``               -> ``SQLHANDLER_OIDC_ENABLED``
* ``RAG_OIDC_ISSUER``                -> ``SQLHANDLER_OIDC_ISSUER``
* ``RAG_OIDC_AUDIENCE``              -> ``SQLHANDLER_OIDC_AUDIENCE``
* ``RAG_OIDC_IDENTITY_CLAIM``        -> ``SQLHANDLER_OIDC_IDENTITY_CLAIM``
* ``RAG_OIDC_JWKS_URL``              -> ``SQLHANDLER_OIDC_JWKS_URL``
* ``RAG_OIDC_JWKS_REFRESH_SECONDS``  -> ``SQLHANDLER_OIDC_JWKS_REFRESH_SECONDS``
* ``RAG_OIDC_FETCH_TIMEOUT_SECONDS`` -> ``SQLHANDLER_OIDC_FETCH_TIMEOUT_SECONDS``
* ``RAG_OIDC_CLOCK_SKEW_SECONDS``    -> ``SQLHANDLER_OIDC_CLOCK_SKEW_SECONDS``
* (no RAG counterpart)                ``SQLHANDLER_JWKS_FORCE_MIN_INTERVAL``

RAG-only concepts deliberately NOT carried over (SQLhandler has no per-user
dataset registry to consult): ``RAG_OIDC_OBSERVED_TTL`` and the
``{DATA_PATH}/access/observed.json`` sidecar, the admin/clients registry
consultation, and the overlay ``oidc`` alias / ``blocked`` machinery. This
module resolves VERIFIED CLAIMS; the caller rung in ``sqlhandler.identity``
decides what they mean. The subject convention matches RAG's registry
identity: the ``SQLHANDLER_OIDC_IDENTITY_CLAIM`` claim (default
``preferred_username``) with ``sub`` as the absent-claim fallback — a
present-but-unsuitable primary claim REJECTS the token rather than silently
falling back (the fallback exists for absent claims, not forged ones).

Dependency: stdlib + ``cryptography`` for the RS256 verify (present in the
SQLhandler venv). If ``cryptography`` were ever missing, verification
fail-CLOSED (every JWT declines) — never a hand-rolled crypto path.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import threading
import time
import urllib.request

logger = logging.getLogger("sqlhandler.oidc_identity")

ENABLED_ENV = "SQLHANDLER_OIDC_ENABLED"
ISSUER_ENV = "SQLHANDLER_OIDC_ISSUER"
AUDIENCE_ENV = "SQLHANDLER_OIDC_AUDIENCE"
IDENTITY_CLAIM_ENV = "SQLHANDLER_OIDC_IDENTITY_CLAIM"
JWKS_URL_ENV = "SQLHANDLER_OIDC_JWKS_URL"
JWKS_REFRESH_ENV = "SQLHANDLER_OIDC_JWKS_REFRESH_SECONDS"
FETCH_TIMEOUT_ENV = "SQLHANDLER_OIDC_FETCH_TIMEOUT_SECONDS"
CLOCK_SKEW_ENV = "SQLHANDLER_OIDC_CLOCK_SKEW_SECONDS"
FORCE_MIN_INTERVAL_ENV = "SQLHANDLER_JWKS_FORCE_MIN_INTERVAL"
#: Opt-in for a plain-HTTP JWKS endpoint OUTSIDE the loopback/in-cluster
#: allowlist. Off by default: an unauthenticated http JWKS lets a network
#: attacker substitute the signing keys and mint tokens that verify.
ALLOW_INSECURE_ENDPOINTS_ENV = "SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS"

DEFAULT_AUDIENCE = "ua"
DEFAULT_IDENTITY_CLAIM = "preferred_username"
DEFAULT_JWKS_REFRESH = 3600.0
DEFAULT_FETCH_TIMEOUT = 3.0
DEFAULT_CLOCK_SKEW = 60.0
#: Min seconds between two FORCED (unknown-kid) refetches of one JWKS URL.
#: The unknown-kid path is reachable with UNAUTHENTICATED garbage tokens, so
#: without this floor any client could drive one outbound fetch per request.
DEFAULT_FORCE_MIN_INTERVAL = 60.0

# The identity-claim fallback chain's last resort (stable, unique, opaque).
_FALLBACK_CLAIM = "sub"
# Down-IdP backoff: after a failed JWKS fetch, fail fast for this long.
_NEGATIVE_TTL = 60.0
# Response cap — a real JWKS is a few KB; anything larger is refused
# (the read is bounded to cap+1, so a hostile body is never slurped in).
_JWKS_MAX_BYTES = 262_144
# JWT segments are unpadded base64url (optional trailing '=' tolerated).
_JWT_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")

_TRUE = ("1", "true", "yes")
# RAG's registry name rules (admin_registry._NAME_RE): the identity claim /
# sub must yield a name of this shape — shared vocabulary, not a new one.
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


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

    One loud WARNING per process the first time the escape is used: an
    unauthenticated http JWKS lets a network attacker substitute the
    signing keys, which is exactly what the default policy refuses.
    """
    global _INSECURE_WARNED
    if _env_str(ALLOW_INSECURE_ENDPOINTS_ENV).lower() not in _TRUE:
        return False
    if not _INSECURE_WARNED:
        _INSECURE_WARNED = True
        logger.warning(
            "%s=1 — plain-HTTP OIDC endpoints are permitted: the JWKS can be "
            "sniffed or substituted on the network",
            ALLOW_INSECURE_ENDPOINTS_ENV,
        )
    return True


def _is_local_host(host: str) -> bool:
    """Loopback literals + the in-cluster name shapes the chart documents.

    Name-only on purpose (NO DNS resolution): the transport policy must not
    be steerable by whoever answers DNS for an otherwise-public name. The
    in-cluster shapes are the ones ``helm/values.yaml`` documents for an
    ``http://...svc`` Keycloak JWKS endpoint.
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
    """Transport policy for every endpoint whose content we trust.

    https is REQUIRED. Plain http is tolerated ONLY for a loopback or
    in-cluster host (the chart's documented ``http://...svc`` in-cluster
    JWKS) or under the explicit ``SQLHANDLER_OIDC_ALLOW_INSECURE_ENDPOINTS``
    opt-in. Otherwise an unauthenticated http JWKS lets a network attacker
    substitute signing keys and mint tokens that verify (AEGIS 2026-12-10
    finding 38). ``oidc_sso`` carries the same policy for its endpoints.
    """
    import urllib.parse

    parsed = urllib.parse.urlparse(str(url or ""))
    scheme = (parsed.scheme or "").lower()
    if scheme == "https":
        return True
    if scheme != "http":
        return False
    return _is_local_host(parsed.hostname or "") or _allow_insecure_endpoints()


def _endpoint_label(url: str) -> str:
    """``scheme://host[:port]`` for a log/error line — never the userinfo/path."""
    import urllib.parse

    parsed = urllib.parse.urlparse(str(url or ""))
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme or '(none)'}://{host}{port}" if host else (parsed.scheme or "(none)")


def oidc_enabled() -> bool:
    """True when the OIDC resolver is both switched on and fully configured.

    ``SQLHANDLER_OIDC_ENABLED`` alone is not enough: without
    ``SQLHANDLER_OIDC_ISSUER`` there is nothing to verify tokens against, so
    the resolver stays inert (fail-closed) and :func:`warn_if_misconfigured`
    screams once at startup. Read per request — enabling OIDC needs no restart.
    """
    return _flag_set() and bool(_env_str(ISSUER_ENV))


def warn_if_misconfigured(server_label: str) -> bool:
    """Loud one-shot startup warning: enabled but unusable.

    Returns True when ``SQLHANDLER_OIDC_ENABLED`` is set without a usable
    issuer — the state in which the resolver is inert and every JWT 401s
    (fail-closed). Call from the server's HTTP-mode startup only (stdio dev
    use never verifies tokens).
    """
    if not _flag_set() or _env_str(ISSUER_ENV):
        return False
    line = "=" * 72
    print(line)
    print(f"WARNING: {ENABLED_ENV} is set but {ISSUER_ENV} is empty — {server_label} will NOT")
    print("accept OIDC JWTs (fail-closed). Set the issuer (e.g. a Keycloak realm URL) to")
    print(f"activate JWT sign-in, or clear {ENABLED_ENV} to silence this warning.")
    print(line)
    return True


def oidc_status() -> dict:
    """Small introspection helper — no secrets. ``enabled`` reports the
    EFFECTIVE state (flag AND issuer)."""
    return {
        "enabled": oidc_enabled(),
        "issuer": _env_str(ISSUER_ENV) or None,
        "audience": _env_str(AUDIENCE_ENV) or DEFAULT_AUDIENCE,
        "identity_claim": _env_str(IDENTITY_CLAIM_ENV) or DEFAULT_IDENTITY_CLAIM,
    }


# ---------------------------------------------------------------------------
# Token shape + verification
# ---------------------------------------------------------------------------


def is_jwt_format(token: str) -> bool:
    """Cheap pre-check: three dot-separated base64url segments (a JWT's shape).

    Opaque static keys are (with overwhelming probability) not JWT-shaped, so
    the identity ladder routes only plausible JWTs into verification — an
    ordinary key never costs a parse and is never mistaken for a token.
    Deliberately decodes and verifies NOTHING.
    """
    if not isinstance(token, str):
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    return all(part and _JWT_SEGMENT_RE.match(part) for part in parts)


def _b64url_bytes(segment: str) -> bytes:
    if not _JWT_SEGMENT_RE.match(segment):
        raise ValueError("segment is not base64url")
    return base64.urlsafe_b64decode((segment + "=" * (-len(segment) % 4)).encode("ascii"))


def _b64url_uint(segment: str) -> int:
    return int.from_bytes(_b64url_bytes(segment), "big")


def _b64url_json(segment: str) -> dict | None:
    try:
        doc = json.loads(_b64url_bytes(segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def _fail(reason: str, detail: str | None = None) -> None:
    """Log a short reason code (never any token material) and give the
    caller its ``None`` verdict.

    DEBUG level: a per-request rung decline must not spam the log. The
    function is a REASON LOGGER, not an exception: callers ``_fail(...)``
    then ``return None`` themselves (fail-closed), so the log line and the
    decline always travel together. Historically a few call sites wrote
    ``return _fail(...) or None`` — same verdict, but mypy rightly flags a
    value taken from a ``-> None`` function, so the split form is canonical.
    """
    logger.debug("OIDC JWT rejected: %s%s", reason, f" ({detail})" if detail else "")


def _jwks_url() -> str:
    explicit = _env_str(JWKS_URL_ENV)
    if explicit:
        return explicit
    return f"{_env_str(ISSUER_ENV).rstrip('/')}/protocol/openid-connect/certs"


# JWKS cache (per JWKS URL): stamp -> keys, plus a negative cache so a down
# IdP cannot be hammered per request. The LOCK protects the cache dicts only —
# the network fetch runs OUTSIDE it, so a slow/hostile IdP can never serialize
# every request behind one in-flight fetch. ``_jwks_fetching`` records the URLs
# with a fetch in flight so concurrent callers do not stampede (single-process
# semantics, like the caches themselves); ``_forced_refetch_at`` rate-limits
# the unknown-kid force path per URL.
_jwks_lock = threading.Lock()
_jwks_cache: dict[str, tuple[float, dict[str, tuple[int, int]]]] = {}
_jwks_negative: dict[str, float] = {}
_jwks_fetching: set[str] = set()
_forced_refetch_at: dict[str, float] = {}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect (AEGIS 2026-12-10 finding 39).

    The JWKS URL is a trust anchor. urllib's default opener follows 3xx
    redirects, so a compromised/attacker-influenced endpoint could bounce
    the fetch to ``http://169.254.169.254/`` or an in-cluster service — a
    host the transport/proxy policy never saw. Returning None makes the 3xx
    surface as an HTTPError, which the caller treats as a failed fetch.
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
    """Read at most *limit* bytes; refuse a larger body (no silent truncation).

    ``HTTPResponse.read(n)`` caps the bytes read, but a body truncated by
    the OLD cap only surfaced later as a generic JSON/parse failure; reading
    cap+1 detects the oversize case explicitly (AEGIS 2026-12-10 finding 58).
    """
    body = resp.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"response body exceeds the {limit}-byte cap")
    return body


def _fetch_jwks(url: str, timeout: float) -> dict[str, tuple[int, int]]:
    """Fetch + parse the JWKS into ``{kid: (n, e)}`` (raises on failure).

    Cert verification stays ON; when ``REMOTE_CA_BUNDLE`` points at a
    platform CA bundle (the PCAI private-CA case), it is trusted via a
    dedicated SSL context — the D22 hotfix pattern from RAG's oidc_sso — so
    the EXTERNAL https issuer URL (e.g. the ezaf-gateway front) becomes
    usable from the pod, not just the in-cluster plain-HTTP endpoint.
    The transport policy (:func:`transport_allowed`) is enforced BEFORE any
    request is built, and redirects are refused.
    """
    import urllib.parse

    if not transport_allowed(url):
        raise ValueError(
            f"JWKS URL refused ({_endpoint_label(url)}): https is required except for a "
            f"loopback/in-cluster host or {ALLOW_INSECURE_ENDPOINTS_ENV}=1"
        )
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "sqlhandler"})
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    ca_bundle = os.environ.get("REMOTE_CA_BUNDLE", "").strip()
    if url.lower().startswith("https://") and ca_bundle:
        handlers.append(urllib.request.HTTPSHandler(context=_ssl_context_for(ca_bundle)))
    host = urllib.parse.urlparse(url).hostname or ""
    if _is_local_host(host):
        # in-cluster/loopback: never route through an ambient proxy
        handlers.insert(0, urllib.request.ProxyHandler({}))
    # build_opener takes handlers POSITIONALLY (*handlers) — the handlers=
    # kwarg raised TypeError on every fetch, killing the OIDC rung when
    # REMOTE_CA_BUNDLE is set (the same live G2 bug RAG hit 2026-10-02).
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as resp:
        payload = json.loads(_read_capped(resp, _JWKS_MAX_BYTES).decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        raise TypeError("JWKS payload is not a {keys: [...]} document")
    keys: dict[str, tuple[int, int]] = {}
    for jwk in payload["keys"]:
        if not isinstance(jwk, dict):
            continue
        kid = jwk.get("kid")
        pair = _rsa_pair_from_jwk(jwk)
        if isinstance(kid, str) and kid and pair is not None:
            keys[kid] = pair
    if not keys:
        raise ValueError("JWKS carries no usable RSA signing keys")
    return keys


def _rsa_pair_from_jwk(jwk: dict) -> tuple[int, int] | None:
    """``(n, e)`` for one RSA/signature JWK, else None (non-RSA skipped)."""
    if jwk.get("kty") != "RSA" or jwk.get("use") not in (None, "sig"):
        return None
    try:
        return _b64url_uint(str(jwk["n"])), _b64url_uint(str(jwk["e"]))
    except (KeyError, ValueError):
        return None


def _jwks_keys(url: str, *, force: bool = False) -> dict[str, tuple[int, int]] | None:
    """``{kid: (n, e)}`` from the TTL-cached JWKS (fetch when stale/forced).

    ``force=True`` is the unknown-``kid`` rotation path: ONE immediate
    refetch — RATE LIMITED to at most one per ``url`` per
    ``SQLHANDLER_JWKS_FORCE_MIN_INTERVAL`` seconds (default 60), because an
    UNAUTHENTICATED garbage token with a random ``kid`` reaches this path;
    inside the window the cached keys are returned as-is (or None when there
    are none) WITHOUT touching the network. A failed fetch (network/parse)
    arms the negative cache — forced or not, ``None`` comes back until the
    backoff elapses, so a down IdP sees at most one attempt per backoff
    window per replica. The fetch runs OUTSIDE ``_jwks_lock`` (a
    ``_jwks_fetching`` marker prevents concurrent stampedes), so a slow IdP
    cannot serialize unrelated requests behind the lock.
    """
    ttl = _env_float(JWKS_REFRESH_ENV, DEFAULT_JWKS_REFRESH)
    timeout = _env_float(FETCH_TIMEOUT_ENV, DEFAULT_FETCH_TIMEOUT)
    now = time.time()
    if force:
        min_interval = _env_float(FORCE_MIN_INTERVAL_ENV, DEFAULT_FORCE_MIN_INTERVAL)
        with _jwks_lock:
            last = _forced_refetch_at.get(url)
            if last is not None and (now - last) < min_interval:
                cached = _jwks_cache.get(url)
                return cached[1] if cached else None
            _forced_refetch_at[url] = now
    with _jwks_lock:
        cached = _jwks_cache.get(url)
        if not force and cached and (now - cached[0]) < ttl:
            return cached[1]
        negative_until = _jwks_negative.get(url)
        if negative_until and now < negative_until:
            return None
        if url in _jwks_fetching:
            # Another thread is already fetching: never block on it — serve
            # the stale copy (or None) rather than queue behind a timeout.
            return cached[1] if cached else None
        _jwks_fetching.add(url)
    try:
        try:
            keys = _fetch_jwks(url, timeout)  # network, OUTSIDE the lock
        except Exception as exc:  # network/parse failure — fail closed, back off
            with _jwks_lock:
                _jwks_negative[url] = time.time() + _NEGATIVE_TTL
            logger.warning(
                "OIDC JWKS fetch failed (%s: %s) — JWT verification is briefly unavailable",
                type(exc).__name__,
                exc,
            )
            return None
        with _jwks_lock:
            _jwks_negative.pop(url, None)
            _jwks_cache[url] = (time.time(), keys)
        return keys
    finally:
        # Always release the stampede marker (even on a BaseException), so a
        # single aborted fetch can never wedge the guard permanently.
        with _jwks_lock:
            _jwks_fetching.discard(url)


def _verify_rs256(signing_input: bytes, signature: bytes, key: tuple[int, int]) -> bool:
    """PKCS1v15/SHA256 verification against one JWKS RSA public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    n, e = key
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _configured_audiences() -> tuple[str, ...]:
    """The accepted audiences: SQLHANDLER_OIDC_AUDIENCE (comma-separated).

    Defaults to DEFAULT_AUDIENCE ("ua") when unset. A list lets a Keycloak
    deployment accept both its client id and the realm's default "account"
    audience without weakening the check to "any audience".
    """
    raw = _env_str(AUDIENCE_ENV) or DEFAULT_AUDIENCE
    return tuple(a.strip() for a in raw.split(",") if a.strip()) or (DEFAULT_AUDIENCE,)


def _audience_matches(claims: dict) -> bool:
    """``aud`` MUST contain the expected audience; ``azp`` is ADDITIONAL.

    Audit 2026-11-12 P3: the previous shape returned on ``azp`` alone, so a
    token minted for another service (``aud: ["other"]``) passed whenever its
    authorized party happened to be this client. Now:

    * ``aud`` (string or list) must contain one of the configured audiences;
    * when ``azp`` is present it must ALSO be one of them (the authorized
      party is us, not merely one of the token's audiences).

    SQLHANDLER_OIDC_AUDIENCE is a COMMA-SEPARATED list, because a real
    Keycloak deployment needs two: the app's own client id AND the realm's
    default "account" audience that access tokens carry. Requiring exactly one
    value made every Keycloak token fail with a bare 401 (cross-validation
    2026-11-12 flagged the discovery trap); listing both stays strict.
    """
    audiences = _configured_audiences()
    aud = claims.get("aud")
    if isinstance(aud, str):
        presented = [aud]
    elif isinstance(aud, list):
        presented = [a for a in aud if isinstance(a, str)]
    else:
        presented = []
    if not any(a in audiences for a in presented):
        return False
    azp = claims.get("azp")
    return azp is None or azp in audiences


_AUDIENCE_WARNED = False


def _warn_audience_once(presented: str, configured: tuple[str, ...]) -> None:
    """One loud, actionable line per process when an audience check fails."""
    global _AUDIENCE_WARNED
    if _AUDIENCE_WARNED:
        return
    _AUDIENCE_WARNED = True
    logger.warning(
        "OIDC audience mismatch: token aud=%s, accepted=%s - set "
        "SQLHANDLER_OIDC_AUDIENCE to a comma-separated list that includes the "
        "token's audience (Keycloak access tokens usually carry 'account'), or "
        "add an audience mapper for this client",
        presented,
        ",".join(configured),
    )


def _claims_valid(claims: dict) -> bool:
    """iss/exp/nbf/azp-aud validation (fail-closed, reason-coded)."""
    if claims.get("iss") != _env_str(ISSUER_ENV):
        _fail("issuer")
        return False
    skew = _env_float(CLOCK_SKEW_ENV, DEFAULT_CLOCK_SKEW)
    now = time.time()
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or float(exp) <= now - skew:
        _fail("expired", "exp missing or in the past (clock-skew leeway applied)")
        return False
    nbf = claims.get("nbf")
    if nbf is not None and (not isinstance(nbf, (int, float)) or float(nbf) > now + skew):
        _fail("nbf", "nbf in the future (clock-skew leeway applied)")
        return False
    if not _audience_matches(claims):
        # The one decline an operator can ACT on is logged at WARNING (once per
        # process): a Keycloak token with aud=["account"] against a single
        # configured audience otherwise produces bare 401s with nothing in the
        # log. No token material is logged - only the audience names.
        _warn_audience_once(str(claims.get("aud")), _configured_audiences())
        _fail("audience")
        return False
    return True


def verify_and_decode(token: str) -> dict | None:
    """Verify *token* and return its claims dict, or ``None``.

    Pipeline: header decode -> alg MUST be ``RS256`` (hardcoded; ``none`` /
    ``HS*`` rejected — alg-confusion guard) -> ``kid`` lookup in the cached
    JWKS (one forced refetch on an unknown kid) -> RS256 PKCS1v15/SHA256
    signature verification -> claim validation (``iss`` equality, ``exp``
    leeway, optional ``nbf``, ``azp``/``aud`` audience). ANY failure —
    malformed token, wrong alg, unknown key, bad signature, bad claims,
    disabled resolver, unreachable IdP — returns ``None`` (fail-closed) and
    logs a short reason code; token material is never logged or stored.
    """
    if not oidc_enabled() or not is_jwt_format(token):
        _fail("disabled-or-format")
        return None
    header, payload_segment, signature_segment = token.split(".")
    header_doc = _b64url_json(header)
    claims = _b64url_json(payload_segment)
    if header_doc is None or claims is None:
        _fail("format")
        return None
    alg = header_doc.get("alg")
    if alg != "RS256":
        _fail("alg", f"rejected alg {alg!r} (RS256 only — alg-confusion guard)")
        return None
    kid = header_doc.get("kid")
    if not isinstance(kid, str) or not kid:
        _fail("kid", "header carries no kid")
        return None
    try:
        signature = _b64url_bytes(signature_segment)
    except ValueError:
        _fail("format")
        return None
    keys = _jwks_keys(_jwks_url())
    if not keys:
        _fail("jwks", "no usable JWKS (fetch failed or negative-cached)")
        return None
    key = keys.get(kid)
    if key is None:
        # Unknown kid: ONE immediate refetch before failing (rotation pickup).
        key = (_jwks_keys(_jwks_url(), force=True) or {}).get(kid)
    if key is None:
        _fail("kid")
        return None
    if not _verify_rs256(f"{header}.{payload_segment}".encode("ascii"), signature, key):
        _fail("signature")
        return None
    if not _claims_valid(claims):
        return None
    return claims


def subject_from_claims(claims: dict) -> str | None:
    """The stable Caller.subject for verified *claims* — RAG's registry
    identity convention.

    The identity claim (``SQLHANDLER_OIDC_IDENTITY_CLAIM``, default
    ``preferred_username``) first, then ``sub`` as the ABSENT-claim
    fallback. The name must satisfy RAG's registry name rules
    (``[A-Za-z0-9][A-Za-z0-9._-]{0,63}``) after whitespace stripping; a
    present-but-unsuitable primary claim REJECTS the token (returns None —
    the rung declines) rather than silently falling back: the fallback
    chain exists for absent claims, not for forged or malformed ones.
    """
    claim_name = _env_str(IDENTITY_CLAIM_ENV) or DEFAULT_IDENTITY_CLAIM
    primary = claims.get(claim_name)
    if isinstance(primary, str) and primary.strip():
        name = primary.strip()
        if not _name_ok(name):
            _fail("identity", f"{claim_name} value does not satisfy the name rules")
            return None
        return name
    sub = claims.get(_FALLBACK_CLAIM)
    if isinstance(sub, str) and sub.strip():
        name = sub.strip()
        if not _name_ok(name):
            _fail("identity", "sub value does not satisfy the name rules")
            return None
        return name
    _fail("identity", f"neither {claim_name} nor {_FALLBACK_CLAIM} is a usable string")
    return None


def _name_ok(name: str) -> bool:
    try:
        return bool(_NAME_RE.match(str(name).strip()))
    except Exception:
        return False
