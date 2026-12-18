# blender-mcp — values examples (secret-free, hardlinked to GitHub)

Paste-ready, complete, intentionally **secret-free** example values for this
chart. This folder is mirrored to the public GitHub repo, so nothing
site-private may live here.

- **Real per-site values live in `helm/local/`** — gitignored,
  hardlink-ignored, and excluded from the packaged chart (`.helmignore`).
  Never commit credentials or cluster-private endpoints into this folder.
- **On PCAI**: import the packaged chart once, open the chart's **Helm
  Values** editor, paste one of the full files in, adjust every site-specific
  line, and apply. PCAI replaces the chart's bundled values.yaml entirely,
  which is why the full files carry every key.
- **Operators** (plain Helm) can render/eyeball then install:
  ```bash
  helm template blender-mcp helm/ -f helm/values-examples/values.g2.yaml
  helm template blender-mcp helm/ -f helm/values-examples/values.hosted-trial.yaml
  # hardened zone = g2 + overlay:
  helm template blender-mcp helm/ \
    -f helm/values-examples/values.g2.yaml \
    -f helm/values-examples/values-hardened-g2.yaml
  helm upgrade --install blender-mcp helm/ -n <namespace> -f <values-file>
  ```
- Values walkthrough (required vs optional, persistence, code execution,
  data PVC/audit, GPU, upgrades):
  [../../documentation/DEPLOYMENT.md](../../documentation/DEPLOYMENT.md).

| File | For |
|---|---|
| `values.g2.yaml` | The HPE SE-G2 lab cluster — full values with a literal `<cluster-domain>` placeholder, `gl4f-filesystem` RWX PVC, Kyverno on, metrics + ServiceMonitor on, code exec off, S3 render links off. |
| `values.hosted-trial.yaml` | A customer hosted-trial environment — full values with `${DOMAIN_NAME}` placeholders where the PCAI build resolves them, default-StorageClass RWO PVC, Kyverno/metrics off, code exec off, S3 render links off. |
| `values-hardened-g2.yaml` | **Overlay** on the g2 document (not standalone): MCP network zone ON with the authorized caller namespaces, per-node probe CIDRs, an `extraAllowedHosts` example, Kyverno on, VS kept rendered. |

**Before the first apply — pre-deploy the key Secret.** All examples point
`apiKey.existingSecret` at the fleet convention `mcp-fleet-apikeys` (key
`api-keys`); the pod fails loud (`CreateContainerConfigError`) until the
Secret exists, and the chart never creates or inlines the key:

```bash
kubectl -n <namespace> create secret generic mcp-fleet-apikeys \
  --from-literal='api-keys=<key1>,<key2>'
```

**Render links via S3 (`renderStorage`) are off in both full examples.** With
render storage off, `look`'s default (`base64=false`) returns a caption only —
pass `base64=true` to get the render inline; with render storage on, the
default returns the caption plus a time-limited presigned link instead of
base64. To turn links on, create the bucket and an operator-created Secret
carrying the S3 key pair (keys `accessKey` / `secretKey` by default), then
set `renderStorage.enabled: true` with `endpoint`, `publicEndpoint`, `bucket`
and `existingSecret`. Key material never goes in a values file. The
bucket/Secret commands and the SeaweedFS values are in
[../../documentation/DEPLOYMENT.md](../../documentation/DEPLOYMENT.md)
("Render links via S3 (optional)").

This server exposes a headless Blender instance and can be armed to run
arbitrary Python in the sidecar pod (`tools.allowCodeExec`); it ships with
code execution **off** and safe mode **on**. Never expose it without the
mandatory API key and the gateway's oauth2 layer, and review
`documentation/DEPLOYMENT.md` before enabling code execution. The Blender
sidecar image bundles GPL-3.0-or-later components (Blender + the upstream
addon); see the chart NOTES and the sidecar README for attribution.

Sanitization rule for anything added here: no keys, tokens, passwords, or
usernames — only role-named `<UPPER_SNAKE>` placeholders, `<cluster-domain>`,
and the one non-user placeholder `${DOMAIN_NAME}` that PCAI substitutes.
