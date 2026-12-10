"""Regression tests for AEGIS scan_bb8d28491285 remediation (impl-tooling zone).

Each test pins the SECURITY PROPERTY a scan finding called out, not the shape
of the fix:

* finding 2  - the hardlinker secret-scan gate hands the scanner and the dest
               tree to subprocess as argv (no shell), so a metacharacter in
               either path is inert;
* findings 22/23 - the bootstrap defaults are Kubernetes object NAMES and the
               API key itself is generated per run;
* finding 31 - the committed Secret template ships no credential-shaped value;
* finding 34 - the OneLake SP secret never reaches an error string;
* finding 40 - SQLHANDLER_ONELAKE_STORAGE_OPTIONS cannot override the
               credential/endpoint keys;
* finding 53 - the DFS host is a validated operator-config hostname;
* finding 56 - a lake-derived path cannot rewrite the DFS query string;
* finding 62 - an unsafe FABRIC_TENANT_ID never builds the token-endpoint URL.

Run: python -m pytest tests/test_onelake_scan_fixes.py -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
import yaml

from sqlhandler.config import FabricConfig
from sqlhandler.onelake import OneLakeProvider
from sqlhandler.provider import LakehouseError, TableInfo

REPO_ROOT = Path(__file__).resolve().parents[1]
HARDLINKER = REPO_ROOT / "hardlinker.py"
BOOTSTRAP = REPO_ROOT / "scripts" / "bootstrap_admin.py"
SECRETS_TEMPLATE = REPO_ROOT / "helm" / "values-examples" / "secrets.example.yaml"

# Synthetic fixtures; never used against a real service.
SP_SECRET = "sp-secret-fixture-value"  # secret-scan:allow (test fixture, not a real secret)
SP_CLIENT_ID = "sp-client-fixture"

# The credential/endpoint keys the provider owns; operator JSON must not move
# the endpoint or swap the service principal.
LOCKED_OPTION_KEYS = [
    "account_name",
    "azure_client_id",
    "azure_client_secret",
    "azure_tenant_id",
    "blob_endpoint",
    "dfs_endpoint",
]


def _cfg(**overrides) -> FabricConfig:
    base = {
        "tenant_id": "00000000-0000-0000-0000-000000000001",
        "client_id": SP_CLIENT_ID,
        "client_secret": SP_SECRET,
        "lakehouse_abfss_url": "abfss://ws@onelake.dfs.fabric.microsoft.com/lh",
    }
    base.update(overrides)
    return FabricConfig(**base)


def _provider(**overrides) -> OneLakeProvider:
    return OneLakeProvider(_cfg(**overrides))


def _load_module(path: Path, name: str):
    """Import a repo script by PATH (scripts/ and the repo root are not packages)."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _FakeResp:
    """A urlopen() response that is also a context manager (see test_onelake.py)."""

    def __init__(self, payload):
        self._payload = payload

    def read(self):
        return json.dumps(self._payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


@pytest.fixture(scope="module")
def hardlinker_module():
    return _load_module(HARDLINKER, "hardlinker_aegis_under_test")


# ---------------------------------------------------------------- finding 2
def test_secret_scan_gate_cannot_be_reached_through_a_shell(tmp_path, monkeypatch, hardlinker_module):
    """Finding 2: scanner path and dest tree are argv, not a shell command line.

    A dest path containing a double quote and `;` is the exact shape that broke
    the old ``os.system(f'bash "{scanner}" "{dest}"')`` call: the quote closed the
    shell string and the rest ran as commands on the host.
    """
    record = tmp_path / "argv.txt"
    scanner = tmp_path / "fake-scanner.sh"
    scanner.write_text(
        "#!/usr/bin/env bash\n"
        "printf '%s\\n' \"$#\" > \"$ARGV_RECORD\"\n"
        "printf '%s\\n' \"$1\" >> \"$ARGV_RECORD\"\n"
        "exit 0\n",
        encoding="utf-8",
    )
    dest = tmp_path / 'dest"; touch pwned; echo "'
    dest.mkdir()
    monkeypatch.setenv("ARGV_RECORD", str(record))
    monkeypatch.chdir(tmp_path)

    hardlinker_module.secret_scan_gate(str(dest), str(scanner))

    assert not (tmp_path / "pwned").exists(), "shell metacharacters in dest were executed"
    recorded = record.read_text(encoding="utf-8").splitlines()
    assert recorded[0] == "1", "the scanner must receive exactly one argument (the dest tree)"
    assert recorded[1] == str(dest), "dest must be passed literally, never re-parsed by a shell"


def test_secret_scan_gate_still_fails_closed(tmp_path, hardlinker_module):
    """The hardening must not turn the gate into a no-op."""
    scanner = tmp_path / "failing-scanner.sh"
    scanner.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        hardlinker_module.secret_scan_gate(str(tmp_path), str(scanner))
    assert excinfo.value.code == 1


def test_secret_scan_gate_fails_closed_when_scanner_hangs(tmp_path, monkeypatch, hardlinker_module):
    """A wedged scanner must fail the gate, not hang the mirror or pass it."""

    def hangs(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=600)

    monkeypatch.setattr(hardlinker_module.subprocess, "run", hangs)
    with pytest.raises(SystemExit) as excinfo:
        hardlinker_module.secret_scan_gate(str(tmp_path), "scanner.sh")
    assert excinfo.value.code == 1


# ---------------------------------------------------------- findings 22/23
def test_bootstrap_defaults_are_object_names_not_credentials():
    """Findings 22/23: the flagged literals name the Secret and its data key.

    The credential itself is generated per run and appears only as that key's
    VALUE - the defaults never authenticate anything.
    """
    key = hashlib.sha256(b"sqlhandler-aegis-bootstrap-fixture").hexdigest()
    proc = subprocess.run(
        [sys.executable, str(BOOTSTRAP), "--key", key],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    marker = "# objects (Secret authenticates; ConfigMap authorizes)"
    body = proc.stdout[proc.stdout.index(marker) + len(marker):]
    docs = [d for d in yaml.safe_load_all(body) if d]
    secret = next(d for d in docs if d["kind"] == "Secret")
    assert secret["metadata"]["name"] == "sqlhandler-apikey"  # the flagged NAME
    assert list(secret["stringData"]) == ["api-keys"]  # the flagged KEY
    assert secret["stringData"]["api-keys"] == key  # value = generated credential


# ------------------------------------------------------------- finding 31
def test_secret_template_ships_no_credential_value():
    """Finding 31: the committed template carries placeholders, never values."""
    docs = [d for d in yaml.safe_load_all(SECRETS_TEMPLATE.read_text(encoding="utf-8")) if d]
    secrets = [d for d in docs if d.get("kind") == "Secret"]
    assert secrets, "the bootstrap Secret template must still be present"
    for doc in secrets:
        data = doc.get("stringData") or {}
        assert data, f"{doc['metadata']['name']} must still declare its stringData keys"
        for key, value in data.items():
            assert value == "", (
                f"{doc['metadata']['name']}/{key} must stay empty in the committed template; "
                "a filled-in value belongs in the gitignored helm/local/secrets.yaml"
            )


# ------------------------------------------------------------- finding 62
UNSAFE_TENANT_IDS = [
    "../evil",
    "tenant/path",
    "tenant?x=1",
    "tenant#frag",
    "tenant@host",
    "tenant%2F..",
    "ten ant",
]


@pytest.mark.parametrize("tenant_id", UNSAFE_TENANT_IDS)
def test_unsafe_tenant_id_is_rejected_before_any_request(tenant_id, monkeypatch):
    """Finding 62: tenant_id is one path segment of the token endpoint."""
    requests = []
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: requests.append(a))
    with pytest.raises(LakehouseError):
        _provider(tenant_id=tenant_id)
    assert requests == [], "an unsafe tenant id must never build/send a request"


@pytest.mark.parametrize("tenant_id", ["t", "00000000-0000-0000-0000-000000000001", "contoso.onmicrosoft.com"])
def test_valid_tenant_ids_still_accepted(tenant_id):
    """GUIDs, tenant domains and the short label tests use must keep working."""
    assert _provider(tenant_id=tenant_id).config.tenant_id == tenant_id


# ------------------------------------------------------------- finding 53
@pytest.mark.parametrize("authority", ["onelake.dfs.fabric.microsoft.com", "localhost:8080"])
def test_bare_hostname_authority_is_accepted(authority):
    """Finding 53: the DFS/bearer host is operator config - as a bare hostname."""
    assert _provider(fabric_authority=authority).config.fabric_authority == authority


@pytest.mark.parametrize("authority", ["https://evil.example", "evil.example/path", "evil.example?x=1", "evil.example#frag", "attacker@evil.example", ""])
def test_authority_must_be_a_bare_hostname(authority):
    """A scheme/path/query/userinfo in FABRIC_AUTHORITY cannot be turned into a URL part."""
    with pytest.raises(LakehouseError):
        _provider(fabric_authority=authority)


# ------------------------------------------------------------- finding 56
def test_dfs_list_encodes_lake_derived_path_and_keeps_its_own_query(monkeypatch):
    """Finding 56: a table/schema folder name cannot rewrite the DFS request."""
    provider = _provider()
    provider._token = "cached-token"
    provider._token_expires_at = time.time() + 3600
    seen = []

    def fake_urlopen(req, timeout=None):
        seen.append(req)
        return _FakeResp({"paths": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    provider._dfs_list("lh/Tables/sales?resource=blob#frag")
    assert len(seen) == 1
    url = seen[0].full_url
    assert "sales%3Fresource%3Dblob%23frag" in url, url
    assert url.endswith("?recursive=false&resource=filesystem"), url
    assert seen[0].headers["Authorization"] == "Bearer cached-token"


# ------------------------------------------------------------- finding 40
@pytest.mark.parametrize("key", LOCKED_OPTION_KEYS)
def test_storage_options_env_cannot_override_credentials_or_endpoints(key, monkeypatch):
    """Finding 40: operator JSON tunes the client; it does not own auth/addressing."""
    monkeypatch.setenv("SQLHANDLER_ONELAKE_STORAGE_OPTIONS", json.dumps({key: "attacker-controlled"}))
    with pytest.raises(LakehouseError) as excinfo:
        _provider()._storage_options()
    assert key in str(excinfo.value)


def test_storage_options_env_still_tunes_the_object_client(monkeypatch):
    """The legitimate use (timeouts/retries) keeps working; auth stays wired."""
    monkeypatch.setenv(
        "SQLHANDLER_ONELAKE_STORAGE_OPTIONS", json.dumps({"timeout": "30s", "retry_count": 5})
    )
    options = _provider()._storage_options()
    assert options["timeout"] == "30s"
    assert options["retry_count"] == 5
    assert options["azure_client_secret"] == SP_SECRET
    assert options["dfs_endpoint"] == "onelake.dfs.fabric.microsoft.com"


def test_malformed_storage_options_json_still_fails_loudly(monkeypatch):
    """Existing fail-loud contract for a malformed operator JSON is preserved."""
    monkeypatch.setenv("SQLHANDLER_ONELAKE_STORAGE_OPTIONS", "{not-json")
    with pytest.raises(LakehouseError) as excinfo:
        _provider()._storage_options()
    assert "not valid JSON" in str(excinfo.value)


# ------------------------------------------------------------- finding 34
def test_delta_open_error_never_carries_the_client_secret(monkeypatch):
    """Finding 34: delta-rs needs the secret in the options dict, but no error
    string (tool output / log line) may echo it back."""

    class _BoomDeltaTable:
        def __init__(self, *args, **kwargs):
            raise RuntimeError(f"bad storage options: azure_client_secret={SP_SECRET}")

    fake = types.ModuleType("deltalake")
    fake.DeltaTable = _BoomDeltaTable
    monkeypatch.setitem(sys.modules, "deltalake", fake)

    info = TableInfo(name="orders", schema="sales", format="delta")
    with pytest.raises(LakehouseError) as excinfo:
        _provider()._open_delta(info)
    text = str(excinfo.value)
    assert SP_SECRET not in text
    assert "***" in text

