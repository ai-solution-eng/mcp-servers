"""Helm chart tests for BlenderMCP (helm/**).

Every render assertion shells out to the real `helm` binary and parses the
manifest stream with `yaml.safe_load_all`; static values/schema/secret checks
run without helm. Tests skip when `helm` is not on PATH.

Run (from BlenderMCP/):
    PYTHONPATH=src:. /home/andrew/Code/HPE/SQLhandler/.venv/bin/python -m pytest tests/test_chart.py -q
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CHART_DIR = ROOT / "helm"
EXAMPLES_DIR = CHART_DIR / "values-examples"
HELM = shutil.which("helm")

# Release version: owned by bump_version.sh (Chart.yaml version/appVersion and the
# image tags move together). Derive it here so a version bump never edits tests;
# test_chart_metadata_and_version_lockstep asserts the sources agree.
CHART_VERSION = str(yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))["version"])
APP_VERSION = f"v{CHART_VERSION}"

RELEASE = "blender-mcp"
NS = "blender-mcp"
SERVER = "blender-mcp"
SIDECAR = "blender"

requires_helm = pytest.mark.skipif(HELM is None, reason="helm binary is not available")

EXPECTED_TOP_LEVEL = [
    "deployment",
    "image",
    "imagePullSecrets",
    "blender",
    "service",
    "resources",
    "securityContext",
    "containerSecurityContext",
    "tools",
    "audit",
    "renderStorage",
    "apiKey",
    "persistence",
    "metrics",
    "ezua",
    "kyverno",
    "extraAllowedHosts",
    "networkPolicy",
    "podDisruptionBudget",
    "nodeSelector",
    "tolerations",
    "affinity",
    "podAnnotations",
]

EXPECTED_NESTED_KEYS: dict[str, set[str]] = {
    "deployment": {"name", "appName", "replicaCount"},
    "image": {"repository", "tag", "pullPolicy"},
    "blender": {"image", "timeoutSeconds", "gpu", "resources"},
    "service": {"type", "port", "targetPort"},
    "resources": {"requests", "limits"},
    "securityContext": {"runAsNonRoot", "runAsUser", "runAsGroup", "fsGroup", "seccompProfile"},
    "containerSecurityContext": {"readOnlyRootFilesystem", "allowPrivilegeEscalation", "capabilities"},
    "tools": {"allowCodeExec", "safeMode", "maxCodeBytes"},
    "audit": {"enabled"},
    "renderStorage": {
        "enabled",
        "endpoint",
        "publicEndpoint",
        "bucket",
        "prefix",
        "linkTtlSeconds",
        "existingSecret",
        "existingSecretKeyAccess",
        "existingSecretKeySecret",
    },
    "apiKey": {"existingSecret", "existingSecretKey"},
    "persistence": {"enabled", "existingClaim", "storageClassName", "accessModes", "size", "mountPath"},
    "metrics": {"enabled", "serviceMonitor", "interval"},
    "ezua": {"enabled", "domainName", "virtualService", "authorizationPolicy"},
    "kyverno": {"enabled"},
    "networkPolicy": {
        "enabled",
        "sameNamespace",
        "authorizedClients",
        "allowEzafGatewayIngress",
        "ingressGatewayNamespace",
        "ingressGatewayLabels",
        "probeCidrs",
        "probeExceptCidrs",
    },
    "podDisruptionBudget": {"enabled", "minAvailable"},
}

EXPECTED_HARDENED_OVERLAY_PATHS = {
    ("networkPolicy", "enabled"),
    ("networkPolicy", "sameNamespace"),
    ("networkPolicy", "authorizedClients", "namespaces"),
    ("networkPolicy", "allowEzafGatewayIngress"),
    ("networkPolicy", "ingressGatewayNamespace"),
    ("networkPolicy", "ingressGatewayLabels", "app"),
    ("networkPolicy", "probeCidrs"),
    ("networkPolicy", "probeExceptCidrs"),
    ("extraAllowedHosts",),
    ("kyverno", "enabled"),
    ("ezua", "virtualService", "enabled"),
}

SIDECAR_PROBE_CMD = ["sh", "-c", "ss -ltn 2>/dev/null | grep -q ':9876 '"]
HARDENED_NAMESPACES = [
    "pcai-llm",
    "dsh-web-helm",
    "owebui0-11-0",
    "opencode-web-helm",
    "prometheus",
    "monitoring",
]

# renderStorage: DISABLED and secret-free in the chart and in every checked-in
# example; only the gitignored site file (helm/local/values.g2.yaml) turns the
# S3 render links on for the lab cluster.
DISABLED_RENDER_STORAGE = {
    "enabled": False,
    "endpoint": "",
    "publicEndpoint": "",
    "bucket": "",
    "prefix": "renders/",
    "linkTtlSeconds": 3600,
    "existingSecret": "",
    "existingSecretKeyAccess": "accessKey",
    "existingSecretKeySecret": "secretKey",
}
RENDER_STORAGE_ENV_NAMES = [
    "BLENDER_MCP_S3_ENDPOINT",
    "BLENDER_MCP_S3_PUBLIC_ENDPOINT",
    "BLENDER_MCP_S3_BUCKET",
    "BLENDER_MCP_S3_PREFIX",
    "BLENDER_MCP_S3_LINK_TTL_SECONDS",
    "BLENDER_MCP_S3_ACCESS_KEY",
    "BLENDER_MCP_S3_SECRET_KEY",
]
SERVER_ENV_BEFORE_RENDER_STORAGE = [
    "BLENDER_HOST",
    "BLENDER_PORT",
    "BLENDER_MCP_DATA_DIR",
    "BLENDER_MCP_ALLOW_CODE_EXEC",
    "BLENDER_MCP_SAFE_MODE",
    "BLENDER_MCP_MAX_CODE_BYTES",
    "BLENDER_MCP_TIMEOUT_SECONDS",
    "BLENDER_MCP_AUDIT_ENABLED",
    "BLENDER_MCP_AUDIT_FILE",
]
SERVER_ENV_AFTER_RENDER_STORAGE = [
    "BLENDER_MCP_API_KEYS",
    "BLENDER_MCP_API_KEYS_FILE",
    "MCP_HOSTNAME",
    "MCP_EXTRA_ALLOWED_HOSTS",
    "HOME",
]
SIDECAR_ENV_NAMES = [
    "HOME",
    "BLENDER_USER_SCRIPTS",
    "BLENDERMCP_NO_UPDATE_CHECK",
    "TMPDIR",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run_helm(*args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    assert HELM is not None, "helm binary is not available"
    return subprocess.run([HELM, *args], capture_output=True, text=True, timeout=timeout)


def _template(*args: str) -> subprocess.CompletedProcess[str]:
    return _run_helm("template", RELEASE, str(CHART_DIR), "--namespace", NS, *args)


def _render(*args: str) -> tuple[str, list[dict[str, Any]]]:
    """Render the chart and return (raw stdout, parsed documents)."""
    proc = _template(*args)
    assert proc.returncode == 0, f"helm template {' '.join(args)} failed:\n{proc.stderr}"
    assert proc.stderr == "", f"helm template emitted stderr for {' '.join(args)}:\n{proc.stderr}"
    docs = [doc for doc in yaml.safe_load_all(proc.stdout) if doc]
    return proc.stdout, docs


def _by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [doc for doc in docs if doc.get("kind") == kind]


def _one(docs: list[dict[str, Any]], kind: str, name: str | None = None) -> dict[str, Any]:
    matches = [doc for doc in docs if doc.get("kind") == kind and (name is None or doc["metadata"]["name"] == name)]
    assert len(matches) == 1, (
        f"expected exactly one {kind} {name or ''}, got {[doc['metadata']['name'] for doc in matches]}"
    )
    return matches[0]


def _deployment(docs: list[dict[str, Any]]) -> dict[str, Any]:
    return _one(docs, "Deployment", RELEASE)


def _pod_template(docs: list[dict[str, Any]]) -> dict[str, Any]:
    return _deployment(docs)["spec"]["template"]


def _pod(docs: list[dict[str, Any]]) -> dict[str, Any]:
    return _pod_template(docs)["spec"]


def _container(docs: list[dict[str, Any]], name: str) -> dict[str, Any]:
    containers = _pod(docs)["containers"]
    matches = [container for container in containers if container["name"] == name]
    assert len(matches) == 1, f"expected exactly one container {name}, got {[c['name'] for c in containers]}"
    return matches[0]


def _env_map(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    env = container.get("env", [])
    names = [entry["name"] for entry in env]
    assert len(names) == len(set(names)), f"duplicate env names: {names}"
    return {entry["name"]: entry for entry in env}


def _env_value(env: dict[str, dict[str, Any]], name: str) -> str:
    entry = env[name]
    assert "value" in entry, f"{name} should be a literal value, got {entry}"
    value = entry["value"]
    assert isinstance(value, str), f"{name} must render as a string, got {value!r}"
    return value


def _mounts(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {mount["name"]: mount for mount in container.get("volumeMounts", [])}


def _volumes(docs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {volume["name"]: volume for volume in _pod(docs).get("volumes", [])}


def _load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} did not parse to a mapping"
    return data


def _leaf_paths(obj: Any, prefix: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    """Every mapping key path; a scalar, list or empty map is a leaf."""
    if isinstance(obj, dict):
        if not obj:
            return {prefix} if prefix else set()
        paths: set[tuple[str, ...]] = set()
        for key, value in obj.items():
            paths |= _leaf_paths(value, prefix + (key,))
        return paths
    return {prefix}


def _string_leaves(obj: Any) -> list[str]:
    if isinstance(obj, dict):
        return [text for value in obj.values() for text in _string_leaves(value)]
    if isinstance(obj, list):
        return [text for item in obj for text in _string_leaves(item)]
    return [obj] if isinstance(obj, str) else []


def _values() -> dict[str, Any]:
    return _load_yaml(CHART_DIR / "values.yaml")


# ---------------------------------------------------------------------------
# Chart metadata + static values contract (no helm needed)
# ---------------------------------------------------------------------------


def test_chart_metadata_and_version_lockstep():
    chart = _load_yaml(CHART_DIR / "Chart.yaml")
    values = _values()
    assert chart["apiVersion"] == "v2"
    assert chart["name"] == "blender-mcp"
    # Release version is bump_version.sh-owned: pin the X.Y.Z shape and the "v"
    # appVersion prefix, then require pyproject + the package __version__ to
    # have moved with the chart (no hardcoded release number in the tests).
    assert re.fullmatch(r"\d+\.\d+\.\d+", chart["version"])
    assert chart["appVersion"] == f"v{chart['version']}"
    pyproject_version = re.search(
        r'(?m)^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert pyproject_version and pyproject_version.group(1) == chart["version"]
    init_version = re.search(
        r'(?m)^__version__ = "([^"]+)"',
        (ROOT / "src" / "blender_mcp" / "__init__.py").read_text(encoding="utf-8"),
    )
    assert init_version and init_version.group(1) == chart["version"]
    assert chart["type"] == "application"
    assert {"mcp", "hpe", "pcai"} <= set(chart["keywords"])
    assert chart["maintainers"] == [{"name": "HPE AI Solution Engineering"}]
    # release tags stay in lockstep with appVersion (bump_version.sh owns them)
    assert values["image"]["tag"] == chart["appVersion"]
    assert values["blender"]["image"]["tag"] == chart["appVersion"]
    assert values["deployment"]["name"] == chart["name"]
    assert (CHART_DIR / ".helmignore").read_text(encoding="utf-8").strip() == "local/"


def test_values_yaml_exact_schema_and_posture_defaults():
    values = _values()
    assert list(values.keys()) == EXPECTED_TOP_LEVEL
    for key, expected in EXPECTED_NESTED_KEYS.items():
        assert set(values[key]) == expected, f"unexpected nested keys under {key}: {sorted(values[key])}"
    assert set(values["blender"]["image"]) == {"repository", "tag", "pullPolicy"}
    assert set(values["blender"]["resources"]) == {"requests", "limits"}
    assert set(values["blender"]["resources"]["requests"]) == {"cpu", "memory"}
    assert set(values["blender"]["resources"]["limits"]) == {"cpu", "memory"}
    assert set(values["resources"]["requests"]) == {"cpu", "memory"}
    assert set(values["resources"]["limits"]) == {"cpu", "memory"}
    assert set(values["securityContext"]["seccompProfile"]) == {"type"}
    assert set(values["containerSecurityContext"]["capabilities"]) == {"drop"}
    assert set(values["ezua"]["virtualService"]) == {"enabled", "endpoint", "istioGateway", "timeout"}
    assert set(values["ezua"]["authorizationPolicy"]) == {"enabled", "namespace", "providerName"}
    assert set(values["networkPolicy"]["authorizedClients"]) == {"namespaces"}
    assert set(values["networkPolicy"]["ingressGatewayLabels"]) == {"app"}

    # --- exact posture defaults from the build contract ---
    assert values["deployment"] == {"name": "blender-mcp", "appName": "blender-mcp", "replicaCount": 1}
    assert values["image"] == {
        "repository": "ghcr.io/ai-solution-eng/blender-mcp",
        "tag": APP_VERSION,
        "pullPolicy": "IfNotPresent",
    }
    assert values["imagePullSecrets"] == []
    assert values["blender"]["image"] == {
        "repository": "ghcr.io/ai-solution-eng/blender-mcp-blender",
        "tag": APP_VERSION,
        "pullPolicy": "IfNotPresent",
    }
    assert values["blender"]["timeoutSeconds"] == 180
    assert values["blender"]["gpu"] == 0
    assert values["blender"]["resources"] == {
        "requests": {"cpu": "500m", "memory": "1Gi"},
        "limits": {"cpu": "4", "memory": "8Gi"},
    }
    assert values["service"] == {"type": "ClusterIP", "port": 9104, "targetPort": 9104}
    assert values["resources"] == {
        "requests": {"cpu": "100m", "memory": "128Mi"},
        "limits": {"cpu": "1", "memory": "512Mi"},
    }
    assert values["securityContext"] == {
        "runAsNonRoot": True,
        "runAsUser": 10001,
        "runAsGroup": 10001,
        "fsGroup": 10001,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert values["containerSecurityContext"] == {
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert values["tools"] == {"allowCodeExec": False, "safeMode": True, "maxCodeBytes": 65536}
    assert values["audit"] == {"enabled": True}
    assert values["renderStorage"] == DISABLED_RENDER_STORAGE
    assert values["apiKey"] == {"existingSecret": "blender-mcp-apikey", "existingSecretKey": "api-keys"}
    assert values["persistence"] == {
        "enabled": True,
        "existingClaim": "",
        "storageClassName": "",
        "accessModes": ["ReadWriteOnce"],
        "size": "10Gi",
        "mountPath": "/data",
    }
    assert values["metrics"] == {"enabled": False, "serviceMonitor": True, "interval": "30s"}
    assert values["ezua"] == {
        "enabled": True,
        "domainName": "${DOMAIN_NAME}",
        "virtualService": {
            "enabled": True,
            "endpoint": "blender-mcp.${DOMAIN_NAME}",
            "istioGateway": "istio-system/ezaf-gateway",
            "timeout": "660s",
        },
        "authorizationPolicy": {"enabled": False, "namespace": "istio-system", "providerName": "oauth2-proxy"},
    }
    assert values["kyverno"] == {"enabled": False}
    assert values["extraAllowedHosts"] == []
    assert values["networkPolicy"] == {
        "enabled": False,
        "sameNamespace": True,
        "authorizedClients": {"namespaces": []},
        "allowEzafGatewayIngress": True,
        "ingressGatewayNamespace": "istio-system",
        "ingressGatewayLabels": {"app": "istio-ingressgateway"},
        "probeCidrs": [],
        "probeExceptCidrs": [],
    }
    assert values["podDisruptionBudget"] == {"enabled": False, "minAvailable": 1}
    assert values["nodeSelector"] == {}
    assert values["tolerations"] == []
    assert values["affinity"] == {}
    assert values["podAnnotations"] == {}


def test_examples_are_full_documents_with_expected_site_values():
    values = _values()
    values_paths = _leaf_paths(values)
    expected = {
        "values.g2.yaml": {
            "apiKey": {"existingSecret": "mcp-fleet-apikeys", "existingSecretKey": "api-keys"},
            "kyverno": {"enabled": True},
            "metrics": {"enabled": True, "serviceMonitor": True, "interval": "30s"},
            "persistence": {
                "enabled": True,
                "existingClaim": "",
                "storageClassName": "gl4f-filesystem",
                "accessModes": ["ReadWriteMany"],
                "size": "10Gi",
                "mountPath": "/data",
            },
            "tools": {"allowCodeExec": False, "safeMode": True, "maxCodeBytes": 65536},
            "renderStorage": DISABLED_RENDER_STORAGE,
        },
        "values.hosted-trial.yaml": {
            "apiKey": {"existingSecret": "mcp-fleet-apikeys", "existingSecretKey": "api-keys"},
            "kyverno": {"enabled": False},
            "metrics": {"enabled": False, "serviceMonitor": True, "interval": "30s"},
            "persistence": {
                "enabled": True,
                "existingClaim": "",
                "storageClassName": "",
                "accessModes": ["ReadWriteOnce"],
                "size": "10Gi",
                "mountPath": "/data",
            },
            "tools": {"allowCodeExec": False, "safeMode": True, "maxCodeBytes": 65536},
            "renderStorage": DISABLED_RENDER_STORAGE,
        },
    }
    for filename, checks in expected.items():
        example = _load_yaml(EXAMPLES_DIR / filename)
        assert _leaf_paths(example) == values_paths, f"{filename} must carry every values.yaml key and no others"
        for key, expected_value in checks.items():
            assert example[key] == expected_value, f"{filename}: {key} mismatch"
        assert example["blender"]["gpu"] == 0
        assert example["ezua"]["enabled"] is True
        assert example["ezua"]["virtualService"]["enabled"] is True
        assert example["ezua"]["authorizationPolicy"]["enabled"] is False
        assert example["extraAllowedHosts"] == []

    g2 = _load_yaml(EXAMPLES_DIR / "values.g2.yaml")
    hosted = _load_yaml(EXAMPLES_DIR / "values.hosted-trial.yaml")
    assert g2["ezua"]["virtualService"]["endpoint"] == "blender-mcp.<cluster-domain>"
    assert hosted["ezua"]["virtualService"]["endpoint"] == "blender-mcp.${DOMAIN_NAME}"
    assert g2["ezua"]["virtualService"]["istioGateway"] == "istio-system/ezaf-gateway"
    assert hosted["ezua"]["virtualService"]["istioGateway"] == "istio-system/ezaf-gateway"
    assert g2["ezua"]["virtualService"]["timeout"] == "660s"
    assert hosted["ezua"]["virtualService"]["timeout"] == "660s"

    overlay = _load_yaml(EXAMPLES_DIR / "values-hardened-g2.yaml")
    assert _leaf_paths(overlay) == EXPECTED_HARDENED_OVERLAY_PATHS
    netpol = overlay["networkPolicy"]
    assert netpol["enabled"] is True
    assert netpol["sameNamespace"] is True
    assert netpol["authorizedClients"]["namespaces"] == HARDENED_NAMESPACES
    assert netpol["allowEzafGatewayIngress"] is True
    assert netpol["ingressGatewayNamespace"] == "istio-system"
    assert netpol["ingressGatewayLabels"] == {"app": "istio-ingressgateway"}
    assert netpol["probeCidrs"] == ["10.0.0.1/32", "10.0.0.2/32"]
    assert netpol["probeExceptCidrs"] == []
    assert overlay["kyverno"] == {"enabled": True}
    assert overlay["ezua"]["virtualService"]["enabled"] is True
    assert overlay["extraAllowedHosts"], "the hardened overlay must carry an extraAllowedHosts example"


def test_examples_are_secret_free_and_sanitized():
    values = _values()
    assert values["apiKey"] == {"existingSecret": "blender-mcp-apikey", "existingSecretKey": "api-keys"}
    example_files = sorted(EXAMPLES_DIR.glob("*.yaml"))
    assert [path.name for path in example_files] == [
        "values-hardened-g2.yaml",
        "values.g2.yaml",
        "values.hosted-trial.yaml",
    ]
    for path in example_files:
        example = _load_yaml(path)
        if path.name != "values-hardened-g2.yaml":  # the overlay inherits apiKey from the base doc
            assert example["apiKey"] == {"existingSecret": "mcp-fleet-apikeys", "existingSecretKey": "api-keys"}
            assert set(example["apiKey"]) == {"existingSecret", "existingSecretKey"}
        # only the sanctioned placeholders may appear in the values themselves
        # (comments may use prose placeholders such as <name> / <ns>)
        strings = _string_leaves(example)
        assert {match for text in strings for match in re.findall(r"\$\{[^}]*\}", text)} <= {"${DOMAIN_NAME}"}
        assert {match for text in strings for match in re.findall(r"<[A-Za-z0-9_ -]+>", text)} <= {"<cluster-domain>"}

    scanned = [
        CHART_DIR / "values.yaml",
        CHART_DIR / "Chart.yaml",
        CHART_DIR / "templates" / "NOTES.txt",
        EXAMPLES_DIR / "README.md",
        *example_files,
    ]
    weak_patterns = [
        (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
        (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "long hex token"),
        (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"), "base64-ish token"),
        (re.compile(r"(?i)\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub token"),
        (re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{16,}\b"), "API secret key"),
    ]
    for path in scanned:
        text = path.read_text(encoding="utf-8")
        for pattern, label in weak_patterns:
            match = pattern.search(text)
            assert match is None, f"{path} looks like it contains a {label}: {match.group(0)!r}"
    notes = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
    assert "openssl rand -hex 32" in notes  # placeholder command, not a literal key


# ---------------------------------------------------------------------------
# Lint
# ---------------------------------------------------------------------------


@requires_helm
@pytest.mark.parametrize(
    ("label", "args"),
    [
        ("default", []),
        ("g2", ["-f", "values.g2.yaml"]),
        ("hosted-trial", ["-f", "values.hosted-trial.yaml"]),
        ("hardened-g2", ["-f", "values.g2.yaml", "-f", "values-hardened-g2.yaml"]),
    ],
)
def test_helm_lint(label, args):
    resolved: list[str] = []
    for arg in args:
        candidate = EXAMPLES_DIR / arg
        resolved.append(str(candidate) if candidate.is_file() else arg)
    proc = _run_helm("lint", str(CHART_DIR), *resolved)
    assert proc.returncode == 0, f"helm lint ({label}) failed:\n{proc.stdout}\n{proc.stderr}"
    combined = proc.stdout + proc.stderr
    assert "0 chart(s) failed" in combined


# ---------------------------------------------------------------------------
# Default render + baseline resources
# ---------------------------------------------------------------------------


@requires_helm
def test_default_render_is_minimal_clean_and_byte_stable():
    text, docs = _render()
    assert sorted(doc["kind"] for doc in docs) == [
        "Deployment",
        "PersistentVolumeClaim",
        "Service",
        "VirtualService",
    ]
    assert {(doc["kind"], doc["metadata"]["name"]) for doc in docs} == {
        ("Deployment", "blender-mcp"),
        ("PersistentVolumeClaim", "blender-mcp-data"),
        ("Service", "blender-mcp-service"),
        ("VirtualService", "blender-mcp-vs"),
    }
    for doc in docs:
        assert doc["metadata"]["namespace"] == NS, f"{doc['kind']} must live in the release namespace"
    # every optional resource is OFF by default
    for forbidden in (
        "kind: ClusterPolicy",
        "kind: NetworkPolicy",
        "kind: PodDisruptionBudget",
        "kind: ServiceMonitor",
        "kind: AuthorizationPolicy",
        "kind: Secret",
    ):
        assert forbidden not in text
    assert "BLENDER_MCP_METRICS_ENABLED" not in text
    # default endpoint flows through to the VS host and the DNS-rebinding pin
    vs = _one(docs, "VirtualService")
    assert vs["spec"]["hosts"] == ["blender-mcp.${DOMAIN_NAME}"]
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender-mcp.${DOMAIN_NAME}"
    # no wall-clock/random data: the same render is byte-identical
    second_text, _ = _render()
    assert text == second_text


@requires_helm
def test_required_endpoint_failure():
    proc = _template("--set", "ezua.virtualService.endpoint=")
    assert proc.returncode != 0, "an empty endpoint with ezua/VS enabled must fail the render"
    assert "ezua.virtualService.endpoint" in proc.stderr
    assert "required" in proc.stderr.lower()
    assert "kind: VirtualService" not in proc.stdout

    # The authz template enforces the same endpoint when the VS gate is off.
    proc = _template(
        "--set",
        "ezua.virtualService.enabled=false",
        "--set",
        "ezua.authorizationPolicy.enabled=true",
        "--set",
        "ezua.virtualService.endpoint=",
    )
    assert proc.returncode != 0
    assert "ezua.virtualService.endpoint" in proc.stderr

    # With ezua disabled there is no VS/authz, so no endpoint is required.
    text, docs = _render("--set", "ezua.enabled=false", "--set", "ezua.virtualService.endpoint=")
    assert not _by_kind(docs, "VirtualService")
    assert not _by_kind(docs, "AuthorizationPolicy")
    assert "MCP_HOSTNAME" not in text


@requires_helm
def test_virtualservice_host_routes_timeout_and_labels():
    _, docs = _render("--set", "ezua.virtualService.endpoint=blender-mcp.example.com")
    vs = _one(docs, "VirtualService", "blender-mcp-vs")
    assert vs["metadata"]["namespace"] == NS
    assert vs["metadata"]["labels"] == {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    assert vs["spec"]["gateways"] == ["istio-system/ezaf-gateway"]
    assert vs["spec"]["hosts"] == ["blender-mcp.example.com"]
    routes = vs["spec"]["http"]
    assert [route["match"][0]["uri"]["prefix"] for route in routes] == ["/mcp", "/"]
    for route in routes:
        destination = route["route"][0]["destination"]
        assert destination["host"] == "blender-mcp-service.blender-mcp.svc.cluster.local"
        assert destination["port"] == {"number": 9104}
        assert route["timeout"] == "660s"

    # endpoint also pins the DNS-rebinding Host
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender-mcp.example.com"

    # virtualService.enabled=false unrenders the VS without failing the render
    text_off, docs_off = _render("--set", "ezua.virtualService.enabled=false")
    assert not _by_kind(docs_off, "VirtualService")
    assert "kind: VirtualService" not in text_off


@requires_helm
def test_deployment_two_containers_images_and_pod_hardening():
    text, docs = _render()
    deployment = _deployment(docs)
    pod_template = _pod_template(docs)
    assert deployment["metadata"]["labels"] == {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    assert pod_template["metadata"]["labels"] == {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    assert "annotations" not in pod_template["metadata"]
    assert deployment["spec"]["replicas"] == 1
    assert deployment["spec"]["selector"] == {"matchLabels": {"app": "blender-mcp"}}
    pod = pod_template["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"] == {
        "runAsNonRoot": True,
        "runAsUser": 10001,
        "runAsGroup": 10001,
        "fsGroup": 10001,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert "initContainers" not in pod
    assert "imagePullSecrets" not in pod
    assert "nodeSelector" not in pod
    assert "tolerations" not in pod
    assert "affinity" not in pod
    assert [container["name"] for container in pod["containers"]] == [SERVER, SIDECAR]

    server = _container(docs, SERVER)
    assert server["image"] == f"ghcr.io/ai-solution-eng/blender-mcp:{APP_VERSION}"
    assert server["imagePullPolicy"] == "IfNotPresent"
    # no command/args override: the image CMD pins transport/host/port
    assert "command" not in server and "args" not in server
    assert server["ports"] == [{"containerPort": 9104, "name": "mcp"}]
    assert server["securityContext"] == {
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert server["resources"] == {
        "requests": {"cpu": "100m", "memory": "128Mi"},
        "limits": {"cpu": "1", "memory": "512Mi"},
    }

    sidecar = _container(docs, SIDECAR)
    assert sidecar["image"] == f"ghcr.io/ai-solution-eng/blender-mcp-blender:{APP_VERSION}"
    assert sidecar["imagePullPolicy"] == "IfNotPresent"
    assert "command" not in sidecar and "args" not in sidecar
    # loopback-only addon: NO containerPort on the sidecar, ever
    assert "ports" not in sidecar
    assert sidecar["securityContext"] == {
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert sidecar["securityContext"]["readOnlyRootFilesystem"] is True
    assert sidecar["resources"] == {
        "requests": {"cpu": "500m", "memory": "1Gi"},
        "limits": {"cpu": "4", "memory": "8Gi"},
    }
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "nvidia.com/gpu" not in code, "blender.gpu=0 must not render a GPU resource"

    # the sidecar ALWAYS keeps readOnlyRootFilesystem=true, even when the
    # server container's read-only rootfs is relaxed via values
    _, docs_relaxed = _render("--set", "containerSecurityContext.readOnlyRootFilesystem=false")
    assert _container(docs_relaxed, SERVER)["securityContext"]["readOnlyRootFilesystem"] is False
    assert _container(docs_relaxed, SIDECAR)["securityContext"]["readOnlyRootFilesystem"] is True


@requires_helm
def test_sidecar_is_loopback_only_and_never_a_service_port():
    text, docs = _render()
    service = _one(docs, "Service", "blender-mcp-service")
    assert service["spec"]["type"] == "ClusterIP"
    assert service["spec"]["selector"] == {"app": "blender-mcp"}
    assert service["spec"]["ports"] == [{"name": "mcp", "protocol": "TCP", "port": 9104, "targetPort": 9104}]
    assert all(port["port"] != 9876 and port["targetPort"] != 9876 for port in service["spec"]["ports"])
    assert "9876" not in str(service)

    pod = _pod(docs)
    container_ports = [port for container in pod["containers"] for port in container.get("ports", [])]
    assert container_ports == [{"containerPort": 9104, "name": "mcp"}]
    assert all(port["containerPort"] != 9876 for port in container_ports)

    vs = _one(docs, "VirtualService")
    for route in vs["spec"]["http"]:
        assert route["route"][0]["destination"]["port"] == {"number": 9104}

    # the only place 9876 appears in the default render is the server's
    # BLENDER_PORT env and the sidecar probe command — never a network surface
    code_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    for line in code_lines:
        stripped = line.strip()
        if "9876" in stripped:
            assert stripped in {
                'value: "9876"',
                "- name: BLENDER_PORT",
                'command: ["sh", "-c", "ss -ltn 2>/dev/null | grep -q \':9876 \'"]',
            }, f"9876 leaked outside loopback env/probe: {line!r}"

    # NetworkPolicy, when enabled, also opens only the MCP port.
    _, docs_on = _render(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.authorizedClients.namespaces={pcai-llm}",
        "--set",
        "networkPolicy.probeCidrs={172.28.1.61/32}",
    )
    netpol = _one(docs_on, "NetworkPolicy", "blender-mcp-netpol")
    ports = {port["port"] for rule in netpol["spec"]["ingress"] for port in rule["ports"]}
    assert ports == {9104}
    assert "9876" not in str(netpol["spec"])


@requires_helm
def test_env_exact_defaults_ordering_and_toggling():
    _, docs = _render()
    server = _container(docs, SERVER)
    env = _env_map(server)
    assert [entry["name"] for entry in server["env"]] == [
        "BLENDER_HOST",
        "BLENDER_PORT",
        "BLENDER_MCP_DATA_DIR",
        "BLENDER_MCP_ALLOW_CODE_EXEC",
        "BLENDER_MCP_SAFE_MODE",
        "BLENDER_MCP_MAX_CODE_BYTES",
        "BLENDER_MCP_TIMEOUT_SECONDS",
        "BLENDER_MCP_AUDIT_ENABLED",
        "BLENDER_MCP_AUDIT_FILE",
        "BLENDER_MCP_API_KEYS",
        "BLENDER_MCP_API_KEYS_FILE",
        "MCP_HOSTNAME",
        "MCP_EXTRA_ALLOWED_HOSTS",
        "HOME",
    ]
    assert _env_value(env, "BLENDER_HOST") == "127.0.0.1"
    assert _env_value(env, "BLENDER_PORT") == "9876"
    assert _env_value(env, "BLENDER_MCP_DATA_DIR") == "/data"
    assert _env_value(env, "BLENDER_MCP_ALLOW_CODE_EXEC") == "false"
    assert _env_value(env, "BLENDER_MCP_SAFE_MODE") == "true"
    assert _env_value(env, "BLENDER_MCP_MAX_CODE_BYTES") == "65536"
    assert _env_value(env, "BLENDER_MCP_TIMEOUT_SECONDS") == "180"
    assert _env_value(env, "BLENDER_MCP_AUDIT_ENABLED") == "true"
    assert _env_value(env, "BLENDER_MCP_AUDIT_FILE") == "/data/.audit.jsonl"
    assert _env_value(env, "HOME") == "/tmp"
    assert "BLENDER_MCP_METRICS_ENABLED" not in env
    # every literal env value crosses into the container as a string
    for entry in server["env"]:
        if "value" in entry:
            assert isinstance(entry["value"], str), f"{entry['name']} rendered non-string: {entry['value']!r}"

    # tools toggles flow through as quoted true/false/numbers
    _, docs_on = _render(
        "--set",
        "tools.allowCodeExec=true",
        "--set",
        "tools.safeMode=false",
        "--set",
        "tools.maxCodeBytes=1024",
        "--set",
        "blender.timeoutSeconds=300",
    )
    env_on = _env_map(_container(docs_on, SERVER))
    assert _env_value(env_on, "BLENDER_MCP_ALLOW_CODE_EXEC") == "true"
    assert _env_value(env_on, "BLENDER_MCP_SAFE_MODE") == "false"
    assert _env_value(env_on, "BLENDER_MCP_MAX_CODE_BYTES") == "1024"
    assert _env_value(env_on, "BLENDER_MCP_TIMEOUT_SECONDS") == "300"

    # sidecar env is exact too
    sidecar = _container(docs, SIDECAR)
    assert [entry["name"] for entry in sidecar["env"]] == [
        "HOME",
        "BLENDER_USER_SCRIPTS",
        "BLENDERMCP_NO_UPDATE_CHECK",
        "TMPDIR",
    ]
    sidecar_env = _env_map(sidecar)
    assert _env_value(sidecar_env, "HOME") == "/home/blender"
    assert _env_value(sidecar_env, "BLENDER_USER_SCRIPTS") == "/opt/blender-user"
    assert _env_value(sidecar_env, "BLENDERMCP_NO_UPDATE_CHECK") == "1"
    assert _env_value(sidecar_env, "TMPDIR") == "/tmp"


@requires_helm
def test_api_key_secret_wiring_and_never_a_literal():
    text, docs = _render()
    env = _env_map(_container(docs, SERVER))
    entry = env["BLENDER_MCP_API_KEYS"]
    assert "value" not in entry, "the API key must never render as a literal value"
    assert entry["valueFrom"] == {
        "secretKeyRef": {"name": "blender-mcp-apikey", "key": "api-keys"},
    }
    assert "optional" not in entry["valueFrom"]["secretKeyRef"], "a missing Secret must fail the container"
    assert _env_value(env, "BLENDER_MCP_API_KEYS_FILE") == "/etc/mcp-keys/api-keys"

    volumes = _volumes(docs)
    assert volumes["mcp-keys"]["secret"] == {"secretName": "blender-mcp-apikey", "optional": True}
    server_mounts = _mounts(_container(docs, SERVER))
    assert server_mounts["mcp-keys"] == {"name": "mcp-keys", "mountPath": "/etc/mcp-keys", "readOnly": True}
    assert "mcp-keys" not in _mounts(_container(docs, SIDECAR)), "only the server reads the key directory"

    # no Secret object, no key literal, no bootstrap command in rendered manifests
    assert not _by_kind(docs, "Secret")
    assert "kind: Secret" not in text
    assert "api-keys=" not in text
    assert "stringData" not in text

    # custom Secret name/key flow through every reference consistently
    custom_text, custom_docs = _render(
        "--set",
        "apiKey.existingSecret=fleet-keys",
        "--set",
        "apiKey.existingSecretKey=custom-key",
    )
    custom_env = _env_map(_container(custom_docs, SERVER))
    assert custom_env["BLENDER_MCP_API_KEYS"]["valueFrom"] == {
        "secretKeyRef": {"name": "fleet-keys", "key": "custom-key"},
    }
    assert _env_value(custom_env, "BLENDER_MCP_API_KEYS_FILE") == "/etc/mcp-keys/custom-key"
    assert _volumes(custom_docs)["mcp-keys"]["secret"] == {"secretName": "fleet-keys", "optional": True}
    assert "kind: Secret" not in custom_text
    assert "api-keys=" not in custom_text


@requires_helm
def test_render_storage_disabled_by_default_adds_no_s3_env():
    text, docs = _render()
    server = _container(docs, SERVER)
    assert not any(entry["name"].startswith("BLENDER_MCP_S3_") for entry in server["env"])
    assert "BLENDER_MCP_S3_" not in text
    assert [entry["name"] for entry in _container(docs, SIDECAR)["env"]] == SIDECAR_ENV_NAMES

    # enabled=false wins even when the S3 values are filled in: no env and no render failure
    text_off, docs_off = _render(
        "--set", "renderStorage.enabled=false",
        "--set", "renderStorage.endpoint=http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333",
        "--set", "renderStorage.publicEndpoint=https://seaweedfs-s3.example.com",
        "--set", "renderStorage.bucket=blender-renders",
        "--set", "renderStorage.existingSecret=blender-mcp-s3",
    )
    assert "BLENDER_MCP_S3_" not in text_off
    assert not any(entry["name"].startswith("BLENDER_MCP_S3_") for entry in _container(docs_off, SERVER)["env"])

    # an older pasted values document that predates the block (renderStorage null/absent)
    # is treated as disabled: no nil-pointer render, no S3 env, old look() behaviour
    text_old, docs_old = _render("--set", "renderStorage=null")
    assert "BLENDER_MCP_S3_" not in text_old
    assert not any(entry["name"].startswith("BLENDER_MCP_S3_") for entry in _container(docs_old, SERVER)["env"])


@requires_helm
def test_render_storage_enabled_wires_exact_server_env_and_secret_refs():
    text, docs = _render(
        "--set", "renderStorage.enabled=true",
        "--set", "renderStorage.endpoint=http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333",
        "--set", "renderStorage.publicEndpoint=https://seaweedfs-s3.example.com",
        "--set", "renderStorage.bucket=blender-renders",
        "--set", "renderStorage.existingSecret=blender-mcp-s3",
        "--set", "renderStorage.linkTtlSeconds=900",
    )
    server = _container(docs, SERVER)
    # the seven S3 env vars sit between the audit/metrics block and the API keys,
    # and nothing else moved (default ordering stays intact)
    assert [entry["name"] for entry in server["env"]] == (
        SERVER_ENV_BEFORE_RENDER_STORAGE + RENDER_STORAGE_ENV_NAMES + SERVER_ENV_AFTER_RENDER_STORAGE
    )
    env = _env_map(server)
    assert _env_value(env, "BLENDER_MCP_S3_ENDPOINT") == "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333"
    assert _env_value(env, "BLENDER_MCP_S3_PUBLIC_ENDPOINT") == "https://seaweedfs-s3.example.com"
    assert _env_value(env, "BLENDER_MCP_S3_BUCKET") == "blender-renders"
    assert _env_value(env, "BLENDER_MCP_S3_PREFIX") == "renders/"
    assert _env_value(env, "BLENDER_MCP_S3_LINK_TTL_SECONDS") == "900"
    # every rendered literal crosses into the container as a quoted string (TTL included)
    for name in RENDER_STORAGE_ENV_NAMES[:5]:
        assert isinstance(env[name]["value"], str), f"{name} must render as a string"
    # credentials come ONLY from the operator-created Secret via secretKeyRef
    for name, key in (
        ("BLENDER_MCP_S3_ACCESS_KEY", "accessKey"),
        ("BLENDER_MCP_S3_SECRET_KEY", "secretKey"),
    ):
        entry = env[name]
        assert "value" not in entry, f"{name} must never render as a literal value"
        assert entry["valueFrom"] == {"secretKeyRef": {"name": "blender-mcp-s3", "key": key}}
        assert "optional" not in entry["valueFrom"]["secretKeyRef"], "a missing Secret must fail the container"
    # SERVER container only: the sidecar env stays exactly as it was
    assert [entry["name"] for entry in _container(docs, SIDECAR)["env"]] == SIDECAR_ENV_NAMES
    # the chart creates no Secret and inlines no S3 key material
    assert not _by_kind(docs, "Secret")
    assert "kind: Secret" not in text
    assert "stringData" not in text


@requires_helm
def test_render_storage_enabled_optional_values_and_server_defaults():
    base_args = [
        "--set", "renderStorage.enabled=true",
        "--set", "renderStorage.endpoint=http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333",
        "--set", "renderStorage.bucket=blender-renders",
        "--set", "renderStorage.existingSecret=blender-mcp-s3",
    ]
    # chart defaults: publicEndpoint "" (the server signs for endpoint), prefix renders/, TTL 3600
    _, docs = _render(*base_args)
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "BLENDER_MCP_S3_PUBLIC_ENDPOINT") == ""
    assert _env_value(env, "BLENDER_MCP_S3_PREFIX") == "renders/"
    assert _env_value(env, "BLENDER_MCP_S3_LINK_TTL_SECONDS") == "3600"

    # publicEndpoint / prefix / TTL may be emptied: the chart renders "" and the
    # server applies its own defaults (public endpoint -> endpoint, prefix renders/, TTL 3600)
    _, docs_empty = _render(
        *base_args,
        "--set", "renderStorage.publicEndpoint=",
        "--set", "renderStorage.prefix=",
        "--set", "renderStorage.linkTtlSeconds=",
    )
    env_empty = _env_map(_container(docs_empty, SERVER))
    assert _env_value(env_empty, "BLENDER_MCP_S3_PUBLIC_ENDPOINT") == ""
    assert _env_value(env_empty, "BLENDER_MCP_S3_PREFIX") == ""
    assert _env_value(env_empty, "BLENDER_MCP_S3_LINK_TTL_SECONDS") == ""


@requires_helm
@pytest.mark.parametrize("missing_key", ["endpoint", "bucket", "existingSecret"])
def test_render_storage_required_values_fail_the_render(missing_key):
    values = {
        "renderStorage.endpoint": "http://seaweedfs-s3.seaweedfs.svc.cluster.local:8333",
        "renderStorage.bucket": "blender-renders",
        "renderStorage.existingSecret": "blender-mcp-s3",
    }
    values[f"renderStorage.{missing_key}"] = ""
    args = ["--set", "renderStorage.enabled=true"]
    for key, value in values.items():
        args += ["--set", f"{key}={value}"]
    proc = _template(*args)
    assert proc.returncode != 0, f"an empty renderStorage.{missing_key} with renderStorage.enabled=true must fail the render"
    assert "kind: Deployment" not in proc.stdout
    assert "BLENDER_MCP_S3_" not in proc.stdout
    assert f"renderStorage.{missing_key}" in proc.stderr
    assert "renderStorage.enabled" in proc.stderr
    assert "required" in proc.stderr.lower()


@requires_helm
def test_render_storage_custom_secret_name_keys_prefix_and_ttl_flow_through():
    text, docs = _render(
        "--set", "renderStorage.enabled=true",
        "--set", "renderStorage.endpoint=https://s3.internal.example:9000",
        "--set", "renderStorage.publicEndpoint=https://s3.public.example",
        "--set", "renderStorage.bucket=renders-bucket",
        "--set", "renderStorage.prefix=blender/prod/",
        "--set", "renderStorage.linkTtlSeconds=86400",
        "--set", "renderStorage.existingSecret=custom-s3-creds",
        "--set", "renderStorage.existingSecretKeyAccess=AWS_ACCESS_KEY_ID",
        "--set", "renderStorage.existingSecretKeySecret=AWS_SECRET_ACCESS_KEY",
    )
    env = _env_map(_container(docs, SERVER))
    assert env["BLENDER_MCP_S3_ACCESS_KEY"]["valueFrom"] == {
        "secretKeyRef": {"name": "custom-s3-creds", "key": "AWS_ACCESS_KEY_ID"},
    }
    assert env["BLENDER_MCP_S3_SECRET_KEY"]["valueFrom"] == {
        "secretKeyRef": {"name": "custom-s3-creds", "key": "AWS_SECRET_ACCESS_KEY"},
    }
    assert _env_value(env, "BLENDER_MCP_S3_ENDPOINT") == "https://s3.internal.example:9000"
    assert _env_value(env, "BLENDER_MCP_S3_PUBLIC_ENDPOINT") == "https://s3.public.example"
    assert _env_value(env, "BLENDER_MCP_S3_BUCKET") == "renders-bucket"
    assert _env_value(env, "BLENDER_MCP_S3_PREFIX") == "blender/prod/"
    assert _env_value(env, "BLENDER_MCP_S3_LINK_TTL_SECONDS") == "86400"
    assert "custom-s3-creds" in text
    assert not _by_kind(docs, "Secret")


@requires_helm
def test_render_storage_examples_stay_disabled_and_render_no_s3_env():
    for filename in ("values.g2.yaml", "values.hosted-trial.yaml"):
        example = _load_yaml(EXAMPLES_DIR / filename)
        assert example["renderStorage"] == DISABLED_RENDER_STORAGE
        text, docs = _render("-f", str(EXAMPLES_DIR / filename))
        assert "BLENDER_MCP_S3_" not in text, f"{filename} must not enable S3 render links"
        server = _container(docs, SERVER)
        assert not any(entry["name"].startswith("BLENDER_MCP_S3_") for entry in server["env"])
        assert not _by_kind(docs, "Secret")


@requires_helm
def test_transport_security_hostname_and_extra_allowed_hosts():
    own = "blender-mcp-service.blender-mcp.svc.cluster.local:*"

    _, docs = _render()
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender-mcp.${DOMAIN_NAME}"
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == own

    _, docs = _render(
        "--set",
        "ezua.virtualService.endpoint=blender.custom.example",
        "--set",
        "extraAllowedHosts={a.svc,b.svc:*}",
    )
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender.custom.example"
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == f"{own},a.svc,b.svc:*"

    # ezua disabled + no extras -> dev posture: both vars absent
    text, docs = _render("--set", "ezua.enabled=false", "--set", "extraAllowedHosts=null")
    env = _env_map(_container(docs, SERVER))
    assert "MCP_HOSTNAME" not in env
    assert "MCP_EXTRA_ALLOWED_HOSTS" not in env
    assert "MCP_HOSTNAME" not in text
    assert "MCP_EXTRA_ALLOWED_HOSTS" not in text

    # ezua disabled but site extras set -> only the allowlist renders, own svc FIRST
    _, docs = _render("--set", "ezua.enabled=false", "--set", "extraAllowedHosts={a.svc}")
    env = _env_map(_container(docs, SERVER))
    assert "MCP_HOSTNAME" not in env
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == f"{own},a.svc"

    # VS gate off still pins MCP_HOSTNAME when ezua is enabled + endpoint is set
    text, docs = _render("--set", "ezua.virtualService.enabled=false")
    assert not _by_kind(docs, "VirtualService")
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender-mcp.${DOMAIN_NAME}"
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == own
    assert "kind: VirtualService" not in text


@requires_helm
def test_probes_server_http_and_sidecar_exec():
    _, docs = _render()
    server = _container(docs, SERVER)
    assert server["startupProbe"] == {
        "httpGet": {"path": "/healthz", "port": "mcp"},
        "initialDelaySeconds": 5,
        "periodSeconds": 5,
        "failureThreshold": 30,
    }
    assert server["readinessProbe"] == {
        "httpGet": {"path": "/healthz", "port": "mcp"},
        "periodSeconds": 10,
        "failureThreshold": 3,
    }
    assert server["livenessProbe"] == {
        "httpGet": {"path": "/healthz", "port": "mcp"},
        "periodSeconds": 30,
        "failureThreshold": 6,
    }
    assert all(
        probe["httpGet"]["path"] == "/healthz"
        for probe in (server["startupProbe"], server["readinessProbe"], server["livenessProbe"])
    )

    sidecar = _container(docs, SIDECAR)
    for probe in (sidecar["startupProbe"], sidecar["readinessProbe"], sidecar["livenessProbe"]):
        assert probe["exec"] == {"command": SIDECAR_PROBE_CMD}
        assert "httpGet" not in probe and "tcpSocket" not in probe
    assert sidecar["startupProbe"]["periodSeconds"] == 5
    assert sidecar["startupProbe"]["failureThreshold"] == 60
    assert sidecar["readinessProbe"]["periodSeconds"] == 10
    assert sidecar["readinessProbe"]["failureThreshold"] == 6
    assert sidecar["livenessProbe"]["periodSeconds"] == 30
    assert sidecar["livenessProbe"]["failureThreshold"] == 6


@requires_helm
def test_pvc_and_data_volume_wiring():
    _, docs = _render()
    pvc = _one(docs, "PersistentVolumeClaim", "blender-mcp-data")
    assert pvc["metadata"]["namespace"] == NS
    assert pvc["metadata"]["labels"] == {"app": "blender-mcp"}
    assert pvc["spec"]["accessModes"] == ["ReadWriteOnce"]
    assert "storageClassName" not in pvc["spec"], "empty storageClassName must be omitted (cluster default)"
    assert pvc["spec"]["resources"] == {"requests": {"storage": "10Gi"}}

    volumes = _volumes(docs)
    assert volumes["data"] == {"name": "data", "persistentVolumeClaim": {"claimName": "blender-mcp-data"}}
    assert volumes["tmp"] == {"name": "tmp", "emptyDir": {}}
    assert volumes["home-blender"] == {"name": "home-blender", "emptyDir": {}}
    server_mounts = _mounts(_container(docs, SERVER))
    assert server_mounts["data"] == {"name": "data", "mountPath": "/data"}
    assert server_mounts["tmp"]["mountPath"] == "/tmp"
    sidecar_mounts = _mounts(_container(docs, SIDECAR))
    assert sidecar_mounts["data"] == {"name": "data", "mountPath": "/data"}
    assert sidecar_mounts["tmp"]["mountPath"] == "/tmp"
    assert sidecar_mounts["home-blender"] == {"name": "home-blender", "mountPath": "/home/blender"}

    # persistence disabled: no PVC, emptyDir keeps the pod functional
    text_off, docs_off = _render("--set", "persistence.enabled=false")
    assert not _by_kind(docs_off, "PersistentVolumeClaim")
    assert "kind: PersistentVolumeClaim" not in text_off
    assert _volumes(docs_off)["data"] == {"name": "data", "emptyDir": {}}
    assert _mounts(_container(docs_off, SERVER))["data"]["mountPath"] == "/data"

    # explicit existingClaim: PVC suppressed, the claim is mounted verbatim
    _, docs_claim = _render("--set", "persistence.existingClaim=existing-blender-data")
    assert not _by_kind(docs_claim, "PersistentVolumeClaim")
    assert _volumes(docs_claim)["data"] == {
        "name": "data",
        "persistentVolumeClaim": {"claimName": "existing-blender-data"},
    }

    # storage class / access modes / size flow into the PVC
    _, docs_custom = _render(
        "--set",
        "persistence.storageClassName=gl4f-filesystem",
        "--set",
        "persistence.accessModes={ReadWriteMany}",
        "--set",
        "persistence.size=25Gi",
    )
    pvc_custom = _one(docs_custom, "PersistentVolumeClaim", "blender-mcp-data")
    assert pvc_custom["spec"]["storageClassName"] == "gl4f-filesystem"
    assert pvc_custom["spec"]["accessModes"] == ["ReadWriteMany"]
    assert pvc_custom["spec"]["resources"] == {"requests": {"storage": "25Gi"}}

    # mountPath drives DATA_DIR, the audit file path and both containers' mounts
    _, docs_mount = _render("--set", "persistence.mountPath=/mnt/blender")
    env_mount = _env_map(_container(docs_mount, SERVER))
    assert _env_value(env_mount, "BLENDER_MCP_DATA_DIR") == "/mnt/blender"
    assert _env_value(env_mount, "BLENDER_MCP_AUDIT_FILE") == "/mnt/blender/.audit.jsonl"
    assert _mounts(_container(docs_mount, SERVER))["data"]["mountPath"] == "/mnt/blender"
    assert _mounts(_container(docs_mount, SIDECAR))["data"]["mountPath"] == "/mnt/blender"


@requires_helm
def test_audit_env_default_and_disabled_renders_false():
    _, docs = _render()
    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "BLENDER_MCP_AUDIT_ENABLED") == "true"
    assert _env_value(env, "BLENDER_MCP_AUDIT_FILE") == "/data/.audit.jsonl"

    # the server default is TRUE: audit.enabled=false MUST render "false" explicitly
    text, docs_off = _render("--set", "audit.enabled=false")
    env_off = _env_map(_container(docs_off, SERVER))
    assert _env_value(env_off, "BLENDER_MCP_AUDIT_ENABLED") == "false"
    assert "BLENDER_MCP_AUDIT_FILE" not in env_off
    assert 'name: BLENDER_MCP_AUDIT_ENABLED\n              value: "false"' in text


@requires_helm
def test_metrics_and_servicemonitor_gating():
    text, docs = _render()
    assert not _by_kind(docs, "ServiceMonitor")
    assert "kind: ServiceMonitor" not in text
    env = _env_map(_container(docs, SERVER))
    assert "BLENDER_MCP_METRICS_ENABLED" not in env

    # serviceMonitor alone (metrics disabled) renders nothing
    _, docs_sm_only = _render("--set", "metrics.enabled=true", "--set", "metrics.serviceMonitor=false")
    assert not _by_kind(docs_sm_only, "ServiceMonitor")
    env_sm_only = _env_map(_container(docs_sm_only, SERVER))
    assert _env_value(env_sm_only, "BLENDER_MCP_METRICS_ENABLED") == "true"

    # both on: env + ServiceMonitor
    _, docs_on = _render("--set", "metrics.enabled=true", "--set", "metrics.interval=15s")
    env_on = _env_map(_container(docs_on, SERVER))
    assert _env_value(env_on, "BLENDER_MCP_METRICS_ENABLED") == "true"
    sm = _one(docs_on, "ServiceMonitor", "blender-mcp")
    assert sm["metadata"]["namespace"] == NS
    assert sm["metadata"]["labels"] == {"app": "blender-mcp"}
    assert sm["spec"]["selector"] == {"matchLabels": {"app": "blender-mcp"}}
    assert sm["spec"]["endpoints"] == [{"port": "mcp", "path": "/metrics", "interval": "15s"}]


@requires_helm
def test_networkpolicy_off_by_default_and_rules_when_enabled():
    text, docs = _render()
    assert not _by_kind(docs, "NetworkPolicy")
    assert "kind: NetworkPolicy" not in text

    _, docs_on = _render(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.authorizedClients.namespaces={pcai-llm,monitoring}",
        "--set",
        "networkPolicy.probeCidrs={172.28.1.61/32,172.28.1.62/32}",
        "--set",
        "networkPolicy.probeExceptCidrs={10.244.0.0/16}",
    )
    netpol = _one(docs_on, "NetworkPolicy", "blender-mcp-netpol")
    assert netpol["metadata"]["namespace"] == NS
    assert netpol["metadata"]["labels"] == {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    spec = netpol["spec"]
    assert spec["podSelector"] == {"matchLabels": {"app": "blender-mcp"}}
    assert spec["policyTypes"] == ["Ingress"]
    assert "egress" not in spec, "the Blender zone is ingress-only (egress intentionally unrestricted)"
    rules = spec["ingress"]

    # (i) same-namespace pods
    same = [rule for rule in rules if rule["from"] == [{"podSelector": {}}]]
    assert len(same) == 1
    assert same[0]["ports"] == [{"port": 9104, "protocol": "TCP"}]

    # (ii) authorized client namespaces
    ns_rule = [
        rule
        for rule in rules
        if any(
            "namespaceSelector" in peer
            and peer["namespaceSelector"]["matchLabels"].get("kubernetes.io/metadata.name")
            in {"pcai-llm", "monitoring"}
            for peer in rule["from"]
        )
    ]
    assert len(ns_rule) == 1
    assert [peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] for peer in ns_rule[0]["from"]] == [
        "pcai-llm",
        "monitoring",
    ]
    assert ns_rule[0]["ports"] == [{"port": 9104, "protocol": "TCP"}]

    # (iii) ezaf gateway pods
    gw = [
        rule
        for rule in rules
        if any(
            peer.get("podSelector", {}).get("matchLabels", {}).get("app") == "istio-ingressgateway"
            for peer in rule["from"]
        )
    ]
    assert len(gw) == 1
    peer = gw[0]["from"][0]
    assert peer["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "istio-system"}
    assert peer["podSelector"]["matchLabels"] == {"app": "istio-ingressgateway"}
    assert gw[0]["ports"] == [{"port": 9104, "protocol": "TCP"}]

    # (iv) probe CIDRs with except carve-out
    probe_rules = [rule for rule in rules if any("ipBlock" in peer for peer in rule["from"])]
    assert [rule["from"][0]["ipBlock"]["cidr"] for rule in probe_rules] == ["172.28.1.61/32", "172.28.1.62/32"]
    assert all(rule["from"][0]["ipBlock"]["except"] == ["10.244.0.0/16"] for rule in probe_rules)
    assert all(rule["ports"] == [{"port": 9104, "protocol": "TCP"}] for rule in probe_rules)

    # every port opened anywhere in the policy is 9104
    assert {port["port"] for rule in rules for port in rule["ports"]} == {9104}

    # toggles: sameNamespace=false / gateway=false remove those rules
    _, docs_toggled = _render(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.sameNamespace=false",
        "--set",
        "networkPolicy.allowEzafGatewayIngress=false",
    )
    rules_toggled = _one(docs_toggled, "NetworkPolicy")["spec"].get("ingress") or []
    assert rules_toggled == [], (
        "sameNamespace=false + gateway=false with no namespaces/probes leaves a deny-all ingress"
    )


@requires_helm
def test_networkpolicy_refuses_blanket_0000_probe_cidr():
    proc = _template(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.probeCidrs={0.0.0.0/0}",
    )
    assert proc.returncode != 0, "0.0.0.0/0 without probeExceptCidrs must fail the render"
    assert "probeCidrs" in proc.stderr and "0.0.0.0/0" in proc.stderr

    # with a carve-out the broad probe allow is a real posture and renders
    _, docs = _render(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.probeCidrs={0.0.0.0/0}",
        "--set",
        "networkPolicy.probeExceptCidrs={10.244.0.0/16}",
    )
    netpol = _one(docs, "NetworkPolicy")
    probe_rules = [rule for rule in netpol["spec"]["ingress"] if any("ipBlock" in peer for peer in rule["from"])]
    assert probe_rules[0]["from"][0]["ipBlock"] == {"cidr": "0.0.0.0/0", "except": ["10.244.0.0/16"]}

    # when the zone is off the value is inert (no guard, no render)
    _, docs_off = _render("--set", "networkPolicy.probeCidrs={0.0.0.0/0}")
    assert not _by_kind(docs_off, "NetworkPolicy")


@requires_helm
def test_pdb_gating():
    text, docs = _render()
    assert not _by_kind(docs, "PodDisruptionBudget")
    assert "kind: PodDisruptionBudget" not in text

    _, docs_on = _render("--set", "podDisruptionBudget.enabled=true")
    pdb = _one(docs_on, "PodDisruptionBudget", "blender-mcp")
    assert pdb["metadata"]["namespace"] == NS
    assert pdb["metadata"]["labels"] == {"app": "blender-mcp"}
    assert pdb["spec"] == {"minAvailable": 1, "selector": {"matchLabels": {"app": "blender-mcp"}}}

    _, docs_two = _render("--set", "podDisruptionBudget.enabled=true", "--set", "podDisruptionBudget.minAvailable=2")
    assert _one(docs_two, "PodDisruptionBudget")["spec"]["minAvailable"] == 2


@requires_helm
def test_authorizationpolicy_gating_and_shape():
    text, docs = _render()
    assert not _by_kind(docs, "AuthorizationPolicy")
    assert "kind: AuthorizationPolicy" not in text

    _, docs_on = _render("--set", "ezua.authorizationPolicy.enabled=true")
    policy = _one(docs_on, "AuthorizationPolicy", "blender-mcp-auth-policy")
    assert policy["metadata"]["namespace"] == "istio-system"
    assert policy["spec"] == {
        "action": "CUSTOM",
        "provider": {"name": "oauth2-proxy"},
        "rules": [{"to": [{"operation": {"hosts": ["blender-mcp.${DOMAIN_NAME}"]}}]}],
        "selector": {"matchLabels": {"istio": "ingressgateway"}},
    }

    _, docs_custom = _render(
        "--set",
        "ezua.authorizationPolicy.enabled=true",
        "--set",
        "ezua.virtualService.endpoint=blender.custom.example",
        "--set",
        "ezua.authorizationPolicy.namespace=blender-mcp",
        "--set",
        "ezua.authorizationPolicy.providerName=my-provider",
    )
    custom = _one(docs_custom, "AuthorizationPolicy", "blender-mcp-auth-policy")
    assert custom["metadata"]["namespace"] == "blender-mcp"
    assert custom["spec"]["provider"] == {"name": "my-provider"}
    assert custom["spec"]["rules"][0]["to"][0]["operation"]["hosts"] == ["blender.custom.example"]

    # ezua disabled turns the gate off even if authorizationPolicy.enabled is set
    _, docs_off = _render("--set", "ezua.enabled=false", "--set", "ezua.authorizationPolicy.enabled=true")
    assert not _by_kind(docs_off, "AuthorizationPolicy")


@requires_helm
def test_kyverno_gating_and_policy_shape():
    text, docs = _render()
    assert not _by_kind(docs, "ClusterPolicy")
    assert "kind: ClusterPolicy" not in text

    _, docs_on = _render("--set", "kyverno.enabled=true")
    policy = _one(docs_on, "ClusterPolicy", "add-vendor-app-labels-blender-mcp-blender-mcp")
    assert policy["metadata"]["annotations"] == {
        "helm.sh/hook": "pre-install",
        "helm.sh/hook-weight": "-5",
        "helm.sh/hook-delete-policy": "before-hook-creation",
    }
    assert policy["spec"]["background"] is False
    rule = policy["spec"]["rules"][0]
    assert rule["name"] == "add-vendor-app-labels"
    resources = rule["match"]["any"][0]["resources"]
    assert resources["namespaces"] == [NS]
    assert resources["kinds"] == ["Pod", "Deployment", "Service"]
    assert rule["mutate"]["patchStrategicMerge"] == {
        "metadata": {"labels": {"hpe-ezua/type": "vendor-service", "hpe-ezua/app": "blender-mcp"}}
    }


@requires_helm
def test_native_vendor_labels_and_selector_consistency():
    _, docs = _render()
    expected_vendor = {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    assert _deployment(docs)["metadata"]["labels"] == expected_vendor
    assert _pod_template(docs)["metadata"]["labels"] == expected_vendor
    assert _one(docs, "Service")["metadata"]["labels"] == expected_vendor
    assert _one(docs, "VirtualService")["metadata"]["labels"] == expected_vendor
    assert _one(docs, "PersistentVolumeClaim")["metadata"]["labels"] == {"app": "blender-mcp"}

    # selector labels stay consistent everywhere
    assert _deployment(docs)["spec"]["selector"]["matchLabels"] == {"app": "blender-mcp"}
    assert _one(docs, "Service")["spec"]["selector"] == {"app": "blender-mcp"}

    # optional resources keep vendor labels where the contract requires them
    _, docs_on = _render(
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "podDisruptionBudget.enabled=true",
        "--set",
        "metrics.enabled=true",
        "--set",
        "kyverno.enabled=true",
    )
    netpol = _one(docs_on, "NetworkPolicy")
    assert netpol["metadata"]["labels"] == expected_vendor
    assert netpol["spec"]["podSelector"] == {"matchLabels": {"app": "blender-mcp"}}
    assert _one(docs_on, "PodDisruptionBudget")["metadata"]["labels"] == {"app": "blender-mcp"}
    assert _one(docs_on, "ServiceMonitor")["metadata"]["labels"] == {"app": "blender-mcp"}
    assert _one(docs_on, "Deployment")["metadata"]["labels"] == expected_vendor


@requires_helm
def test_gpu_limit_only_on_sidecar_and_only_when_requested():
    text, docs = _render()
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "nvidia.com/gpu" not in code
    server = _container(docs, SERVER)
    assert "nvidia.com/gpu" not in server["resources"].get("limits", {})

    _, docs_on = _render("--set", "blender.gpu=1")
    server = _container(docs_on, SERVER)
    sidecar = _container(docs_on, SIDECAR)
    assert "nvidia.com/gpu" not in server["resources"].get("limits", {})
    assert "nvidia.com/gpu" not in sidecar["resources"]["requests"]
    assert sidecar["resources"]["limits"] == {"cpu": "4", "memory": "8Gi", "nvidia.com/gpu": 1}
    assert sidecar["resources"]["requests"] == {"cpu": "500m", "memory": "1Gi"}

    _, docs_two = _render("--set", "blender.gpu=2")
    assert _container(docs_two, SIDECAR)["resources"]["limits"]["nvidia.com/gpu"] == 2


@requires_helm
def test_pod_placement_annotations_and_pull_secrets(tmp_path: Path):
    overlay = tmp_path / "placement.yaml"
    overlay.write_text(
        yaml.safe_dump(
            {
                "imagePullSecrets": [{"name": "ghcr-pull"}],
                "nodeSelector": {"disktype": "ssd"},
                "tolerations": [{"key": "nvidia.com/gpu", "operator": "Exists", "effect": "NoSchedule"}],
                "affinity": {
                    "nodeAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [
                                {
                                    "matchExpressions": [
                                        {"key": "kubernetes.io/arch", "operator": "In", "values": ["amd64"]}
                                    ]
                                }
                            ]
                        }
                    }
                },
                "podAnnotations": {"example.com/scrape": "true"},
            }
        ),
        encoding="utf-8",
    )
    _, docs = _render("-f", str(overlay))
    pod_template = _pod_template(docs)
    pod = pod_template["spec"]
    assert pod_template["metadata"]["annotations"] == {"example.com/scrape": "true"}
    assert pod["imagePullSecrets"] == [{"name": "ghcr-pull"}]
    assert pod["nodeSelector"] == {"disktype": "ssd"}
    assert pod["tolerations"] == [{"key": "nvidia.com/gpu", "operator": "Exists", "effect": "NoSchedule"}]
    assert pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]


# ---------------------------------------------------------------------------
# Example renders
# ---------------------------------------------------------------------------


@requires_helm
def test_g2_example_renders_clean_and_wires_cluster_values():
    _, docs = _render("-f", str(EXAMPLES_DIR / "values.g2.yaml"))
    assert sorted(doc["kind"] for doc in docs) == [
        "ClusterPolicy",
        "Deployment",
        "PersistentVolumeClaim",
        "Service",
        "ServiceMonitor",
        "VirtualService",
    ]
    for doc in docs:
        if "namespace" in doc["metadata"]:
            assert doc["metadata"]["namespace"] == NS

    endpoint = "blender-mcp.<cluster-domain>"
    vs = _one(docs, "VirtualService")
    assert vs["spec"]["hosts"] == [endpoint]
    assert vs["metadata"]["labels"]["hpe-ezua/app"] == "blender-mcp"

    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "BLENDER_MCP_ALLOW_CODE_EXEC") == "false"
    assert _env_value(env, "BLENDER_MCP_SAFE_MODE") == "true"
    assert _env_value(env, "MCP_HOSTNAME") == endpoint
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == "blender-mcp-service.blender-mcp.svc.cluster.local:*"
    assert _env_value(env, "BLENDER_MCP_METRICS_ENABLED") == "true"
    assert env["BLENDER_MCP_API_KEYS"]["valueFrom"] == {
        "secretKeyRef": {"name": "mcp-fleet-apikeys", "key": "api-keys"},
    }
    assert _env_value(env, "BLENDER_MCP_API_KEYS_FILE") == "/etc/mcp-keys/api-keys"
    assert _volumes(docs)["mcp-keys"]["secret"] == {"secretName": "mcp-fleet-apikeys", "optional": True}

    pvc = _one(docs, "PersistentVolumeClaim", "blender-mcp-data")
    assert pvc["spec"]["storageClassName"] == "gl4f-filesystem"
    assert pvc["spec"]["accessModes"] == ["ReadWriteMany"]
    assert pvc["spec"]["resources"] == {"requests": {"storage": "10Gi"}}
    assert _volumes(docs)["data"]["persistentVolumeClaim"]["claimName"] == "blender-mcp-data"

    sm = _one(docs, "ServiceMonitor", "blender-mcp")
    assert sm["spec"]["endpoints"] == [{"port": "mcp", "path": "/metrics", "interval": "30s"}]
    kyverno = _one(docs, "ClusterPolicy", "add-vendor-app-labels-blender-mcp-blender-mcp")
    assert kyverno["spec"]["rules"][0]["mutate"]["patchStrategicMerge"]["metadata"]["labels"] == {
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    assert not _by_kind(docs, "AuthorizationPolicy")
    assert not _by_kind(docs, "NetworkPolicy")
    assert not _by_kind(docs, "PodDisruptionBudget")
    code = "\n".join(
        line
        for line in _render("-f", str(EXAMPLES_DIR / "values.g2.yaml"))[0].splitlines()
        if not line.lstrip().startswith("#")
    )
    assert "nvidia.com/gpu" not in code, "g2 example keeps blender.gpu at 0"


@requires_helm
def test_hosted_trial_example_renders_clean_with_domain_placeholder():
    _, docs = _render("-f", str(EXAMPLES_DIR / "values.hosted-trial.yaml"))
    assert sorted(doc["kind"] for doc in docs) == [
        "Deployment",
        "PersistentVolumeClaim",
        "Service",
        "VirtualService",
    ]
    for doc in docs:
        assert doc["metadata"]["namespace"] == NS

    endpoint = "blender-mcp.${DOMAIN_NAME}"
    vs = _one(docs, "VirtualService")
    assert vs["spec"]["hosts"] == [endpoint]
    for route in vs["spec"]["http"]:
        assert route["route"][0]["destination"]["host"] == "blender-mcp-service.blender-mcp.svc.cluster.local"
        assert route["route"][0]["destination"]["port"] == {"number": 9104}

    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "BLENDER_MCP_ALLOW_CODE_EXEC") == "false"
    assert _env_value(env, "BLENDER_MCP_SAFE_MODE") == "true"
    assert _env_value(env, "MCP_HOSTNAME") == endpoint
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == "blender-mcp-service.blender-mcp.svc.cluster.local:*"
    assert "BLENDER_MCP_METRICS_ENABLED" not in env
    assert env["BLENDER_MCP_API_KEYS"]["valueFrom"] == {
        "secretKeyRef": {"name": "mcp-fleet-apikeys", "key": "api-keys"},
    }

    pvc = _one(docs, "PersistentVolumeClaim", "blender-mcp-data")
    assert "storageClassName" not in pvc["spec"], "hosted trial uses the cluster default StorageClass"
    assert pvc["spec"]["accessModes"] == ["ReadWriteOnce"]
    assert pvc["spec"]["resources"] == {"requests": {"storage": "10Gi"}}

    assert not _by_kind(docs, "ClusterPolicy")
    assert not _by_kind(docs, "ServiceMonitor")
    assert not _by_kind(docs, "NetworkPolicy")
    assert not _by_kind(docs, "AuthorizationPolicy")
    assert not _by_kind(docs, "PodDisruptionBudget")


@requires_helm
def test_hardened_overlay_merges_onto_g2():
    _, docs = _render(
        "-f",
        str(EXAMPLES_DIR / "values.g2.yaml"),
        "-f",
        str(EXAMPLES_DIR / "values-hardened-g2.yaml"),
    )
    assert sorted(doc["kind"] for doc in docs) == [
        "ClusterPolicy",
        "Deployment",
        "NetworkPolicy",
        "PersistentVolumeClaim",
        "Service",
        "ServiceMonitor",
        "VirtualService",
    ]
    # g2 values survive the merge
    assert _one(docs, "VirtualService")["spec"]["hosts"] == ["blender-mcp.<cluster-domain>"]
    pvc = _one(docs, "PersistentVolumeClaim", "blender-mcp-data")
    assert pvc["spec"]["storageClassName"] == "gl4f-filesystem"
    assert pvc["spec"]["accessModes"] == ["ReadWriteMany"]
    assert _one(docs, "ServiceMonitor", "blender-mcp")["spec"]["endpoints"][0]["port"] == "mcp"
    assert _one(docs, "ClusterPolicy")
    assert _volumes(docs)["mcp-keys"]["secret"]["secretName"] == "mcp-fleet-apikeys"

    env = _env_map(_container(docs, SERVER))
    assert _env_value(env, "MCP_HOSTNAME") == "blender-mcp.<cluster-domain>"
    assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS") == (
        "blender-mcp-service.blender-mcp.svc.cluster.local:*,blender-mcp-service,blender-mcp-service.blender-mcp"
    )
    assert _env_value(env, "BLENDER_MCP_ALLOW_CODE_EXEC") == "false"
    assert _env_value(env, "BLENDER_MCP_METRICS_ENABLED") == "true"
    assert not _by_kind(docs, "AuthorizationPolicy")

    netpol = _one(docs, "NetworkPolicy", "blender-mcp-netpol")
    assert netpol["metadata"]["namespace"] == NS
    assert netpol["metadata"]["labels"] == {
        "app": "blender-mcp",
        "hpe-ezua/type": "vendor-service",
        "hpe-ezua/app": "blender-mcp",
    }
    rules = netpol["spec"]["ingress"]
    ns_rule = [
        rule
        for rule in rules
        if any(
            "namespaceSelector" in peer
            and peer["namespaceSelector"]["matchLabels"].get("kubernetes.io/metadata.name") == "pcai-llm"
            for peer in rule["from"]
        )
    ]
    assert len(ns_rule) == 1
    assert [peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] for peer in ns_rule[0]["from"]] == (
        HARDENED_NAMESPACES
    )
    gateway = [
        rule
        for rule in rules
        if any(
            peer.get("podSelector", {}).get("matchLabels", {}).get("app") == "istio-ingressgateway"
            for peer in rule["from"]
        )
    ]
    assert len(gateway) == 1
    assert gateway[0]["from"][0]["podSelector"]["matchLabels"] == {"app": "istio-ingressgateway"}
    probe_rules = [rule for rule in rules if any("ipBlock" in peer for peer in rule["from"])]
    assert [rule["from"][0]["ipBlock"]["cidr"] for rule in probe_rules] == ["10.0.0.1/32", "10.0.0.2/32"]
    assert {port["port"] for rule in rules for port in rule["ports"]} == {9104}


def test_examples_readme_documents_files_secret_bootstrap_and_sanitization():
    readme = (EXAMPLES_DIR / "README.md").read_text(encoding="utf-8")
    for name in (
        "values.g2.yaml",
        "values.hosted-trial.yaml",
        "values-hardened-g2.yaml",
        "helm/local/",
    ):
        assert name in readme, f"examples README must document {name}"
    assert "create secret generic mcp-fleet-apikeys" in readme
    assert "--from-literal='api-keys=<key1>,<key2>'" in readme
    assert "helm template blender-mcp helm/ -f helm/values-examples/values.g2.yaml" in readme
    assert "-f helm/values-examples/values-hardened-g2.yaml" in readme
    assert "overlay" in readme.lower()
    assert "Sanitization rule" in readme
    assert "allowCodeExec" in readme and "off" in readme
    assert "GPL-3.0-or-later" in readme


@requires_helm
def test_endpoint_host_is_unique_and_consistent_across_resources():
    # endpoints are unique per release/example and start with this server's name
    endpoints: dict[str, str] = {}
    for filename in ("values.g2.yaml", "values.hosted-trial.yaml"):
        example = _load_yaml(EXAMPLES_DIR / filename)
        endpoint = example["ezua"]["virtualService"]["endpoint"]
        assert endpoint.startswith("blender-mcp."), f"{filename}: endpoint must be blender-mcp.<domain>, got {endpoint}"
        assert "/" not in endpoint and "://" not in endpoint
        assert endpoint not in endpoints.values(), f"{filename} reuses another example's gateway host"
        endpoints[filename] = endpoint
    assert len(set(endpoints.values())) == 2

    # VS host, MCP_HOSTNAME, VS destination and the DNS-rebinding allowlist agree
    for filename, endpoint in endpoints.items():
        _, docs = _render("-f", str(EXAMPLES_DIR / filename))
        vs = _one(docs, "VirtualService")
        env = _env_map(_container(docs, SERVER))
        assert vs["spec"]["hosts"] == [endpoint]
        assert _env_value(env, "MCP_HOSTNAME") == endpoint
        service_dns = f"{_one(docs, 'Service')['metadata']['name']}.{NS}.svc.cluster.local"
        assert service_dns == "blender-mcp-service.blender-mcp.svc.cluster.local"
        for route in vs["spec"]["http"]:
            assert route["route"][0]["destination"] == {"host": service_dns, "port": {"number": 9104}}
        assert _env_value(env, "MCP_EXTRA_ALLOWED_HOSTS").split(",")[0] == f"{service_dns}:*"

    # cross-chart: no sibling chart's values-examples claims the same host
    # (the check is vacuous in a standalone GitHub mirror with no siblings)
    for path in sorted(ROOT.parent.glob("*/helm/values-examples/values*.yaml")):
        if ROOT in path.parents:
            continue
        try:
            other = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        other_endpoint = ((other.get("ezua") or {}).get("virtualService") or {}).get("endpoint")
        if isinstance(other_endpoint, str):
            assert other_endpoint not in endpoints.values(), f"gateway host collision with {path}: {other_endpoint}"


# ---------------------------------------------------------------------------
# NOTES.txt
# ---------------------------------------------------------------------------


def _render_notes(*extra: str) -> str:
    assert HELM is not None
    base = [
        "install",
        RELEASE,
        str(CHART_DIR),
        "--namespace",
        NS,
        "--debug",
        "--set",
        "ezua.virtualService.endpoint=blender-mcp.example.com",
        *extra,
    ]
    proc = _run_helm(*base[:5], "--dry-run=client", *base[5:])
    if proc.returncode != 0 and ("unknown flag" in proc.stderr or "invalid argument" in proc.stderr):
        pytest.skip("helm on this host does not support install --dry-run=client")
    assert proc.returncode == 0, f"helm install --dry-run=client failed:\n{proc.stderr}"
    assert "NOTES:" in proc.stdout
    return proc.stdout.split("NOTES:\n", 1)[1]


@requires_helm
def test_notes_secret_bootstrap_endpoints_posture_and_gpl():
    notes = _render_notes()
    # secret bootstrap: operator-created only, chart never inlines the key
    assert "create secret generic blender-mcp-apikey" in notes
    assert '--from-literal="api-keys=$(openssl rand -hex 32)"' in notes
    assert "NEVER creates or inlines the Secret" in notes
    assert "CreateContainerConfigError" in notes
    assert "/etc/mcp-keys/api-keys" in notes
    # endpoints + MCP client JSON with X-API-Key
    assert "http://localhost:9104/mcp" in notes
    assert "https://blender-mcp.example.com/mcp" in notes
    assert '"X-API-Key"' in notes
    assert "X-API-Key: $BLENDER_MCP_KEY" in notes
    # smoke call is the modern stateless tools/list envelope (Mcp-* headers +
    # params._meta); initialize without the version header is the legacy path
    assert "Mcp-Protocol-Version: 2026-07-28" in notes
    assert "Mcp-Method: tools/list" in notes
    assert '"method":"tools/list"' in notes
    assert '"io.modelcontextprotocol/protocolVersion":"2026-07-28"' in notes
    assert '"io.modelcontextprotocol/clientCapabilities":{}' in notes
    assert '"method":"initialize"' not in notes, "initialize + Mcp-Protocol-Version is rejected by the SDK"
    # verification curls + probe hints
    assert "/healthz" in notes
    assert "401 without a key" in notes
    assert "ss -ltn | grep ':9876 '" in notes
    # posture warnings
    assert "CODE EXECUTION IS OFF BY DEFAULT (tools.allowCodeExec=false)" in notes
    assert "tools.safeMode=true is an AST guard, NOT a sandbox" in notes
    assert "arbitrary Python inside the" in notes
    assert "127.0.0.1:9876 (pod loopback) ONLY" in notes
    assert "NOT exposed by any" in notes
    assert "/data/.audit.jsonl" in notes
    assert "Audit: ON" in notes
    assert "persistence.enabled=true, claim blender-mcp-data" in notes
    # licence notice for the GPL sidecar components
    assert "GPL-3.0-or-later" in notes
    assert "Blender 4.5.18 LTS" in notes
    assert "ahujasid/mcp-for-blender v2.6.6" in notes
    assert "MIT-licensed" in notes


@requires_helm
def test_notes_reflect_audit_off_and_gateway_off():
    notes = _render_notes(
        "--set",
        "audit.enabled=false",
        "--set",
        "ezua.virtualService.enabled=false",
    )
    assert 'Audit: OFF — BLENDER_MCP_AUDIT_ENABLED="false"' in notes
    assert "Gateway:" not in notes
    assert "http://localhost:9104/mcp" in notes
    assert "create secret generic blender-mcp-apikey" in notes
