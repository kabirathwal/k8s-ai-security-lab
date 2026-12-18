# Vulnerable Overlay — Baseline Findings

**Scope:** the intentionally-insecure `vulnerable` overlay (`k8s/overlays/vulnerable`), deployed to
namespace `ai-lab-vuln`, with decoy targets in `ai-lab-decoy`.
**Date:** first assessed 2026-10-15; attack evidence (`attacks/04`–`08`) re-captured live on
2026-12-17.
**Status:** the findings tables below are the "before": the vulnerable overlay stays insecure on
purpose. The [Hardened Overlay — Verification](#hardened-overlay--verification) section is the
"after": each finding re-tested on the running hardened copy.

## How findings were gathered
- **Manual exploitation** inside the running lab, using the chat-api pod's mounted ServiceAccount
  token against the Kubernetes API. It starts from an assumed foothold: a shell in the chat-api pod,
  opened with `kubectl exec` to simulate code execution (the app has no known RCE bug).
- **Trivy image scan** — `trivy image chat-api:0.1.0` → [`attacks/trivy-image.txt`](../attacks/trivy-image.txt).
- **Trivy config scan** — `trivy config k8s/overlays/vulnerable` → [`attacks/trivy-config.txt`](../attacks/trivy-config.txt).
- Both Trivy scans are from the 2026-10-15 baseline. The current image, `chat-api:0.2.0`, changes
  only `app/main.py`; the base image and `app/requirements.txt` are the same, so the CVE picture in
  #17–#18 still applies.
- Evidence files `04`–`08` show each exact command (`$ ...`) above its raw output, captured with
  `tee` and not edited by hand.

## Severity key
| Severity | Meaning in this lab |
|---|---|
| **Critical** | Exploited in the lab to reach secrets or cluster control, or a scanner Critical. |
| **High** | Exploited to cross a trust boundary, or a scanner High. |
| **Medium** | Real weakness, not directly exploited to impact on its own. |
| **Low** | Hardening gap / defence-in-depth; low standalone impact. |

A finding demonstrated by hand is rated by its proven impact, which can exceed the scanner's rating
for the same check (e.g. `create pods` is Medium to Trivy but was used here for cross-namespace
execution).

## Findings

### Exploited attack chain (manual)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 1 | ServiceAccount token auto-mounted in the chat-api pod and bound to a cluster-wide role (`automountServiceAccountToken: true` + the `chat-api-vuln` ClusterRoleBinding) | Read the token from the pod and used it as a bearer token to authenticate to the Kubernetes API as `system:serviceaccount:ai-lab-vuln:chat-api` | Critical | [`attacks/04-token-and-secret-read.txt`](../attacks/04-token-and-secret-read.txt) |
| 2 | Cluster-wide secret read (ClusterRole `get`/`list` on `secrets`, KSV-0041) | Direct API `GET` of Secret `db-credentials` in the **other** namespace `ai-lab-decoy` → `200 OK`, full secret returned. The password is only base64-encoded in `data` (encoding, not encryption), and it also appears in plain text in the `last-applied-configuration` annotation, which client-side `kubectl apply` stores on the object | Critical | [`attacks/04-token-and-secret-read.txt`](../attacks/04-token-and-secret-read.txt) |
| 3 | Cluster-wide pod creation (ClusterRole `create` on `pods`, KSV-0048) | Same token created a **privileged** pod `attack-poc` in `ai-lab-decoy` with the node root filesystem mounted (`hostPath: /`). Running as uid 0 on node `ai-lab-worker`, it listed the node's root filesystem, read the node's `/etc/os-release`, and listed the kubelet's data directory (`/var/lib/kubelet`, where node credentials live); then it was deleted. This is node-level compromise reached from a web-app token across namespaces | Critical | [`attacks/05-pod-create.txt`](../attacks/05-pod-create.txt) |
| 4 | Debug endpoint leaks all environment variables (`ENABLE_DEBUG=true`) | `GET /debug/env` returned every env var, including `API_KEY=FAKE-API-KEY`, with no authentication | High | [`attacks/06-debug-env.txt`](../attacks/06-debug-env.txt) |

### RBAC misconfigurations (Trivy config scan)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 5 | ClusterRole `chat-api-vuln` can manage `secrets` cluster-wide (KSV-0041) | Trivy config scan flagged `rbac.yaml` as **CRITICAL**; confirmed by finding #2 | Critical | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 6 | ClusterRole `chat-api-vuln` can `create` pods / workloads cluster-wide (KSV-0048) | Trivy config scan flagged `rbac.yaml` as MEDIUM; confirmed by finding #3 | High | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |

### securityContext misconfigurations (Trivy config scan)
Each applies to **both** the `chat-api` and `ollama` containers.

| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 7 | Runs as root — `runAsUser: 0`, `runAsNonRoot` not set (KSV-0012, KSV-0118, KSV-0020/KSV-0105) | Trivy config scan (HIGH on KSV-0118 "default security context allows root privileges") | High | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 8 | Writable root filesystem — `readOnlyRootFilesystem: false` (KSV-0014) | Trivy config scan (HIGH) | High | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 9 | Privilege escalation allowed — `allowPrivilegeEscalation: true` (KSV-0001) | Trivy config scan (MEDIUM) | Medium | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 10 | No seccomp profile set (KSV-0030, KSV-0104) | Trivy config scan (MEDIUM/LOW) | Medium | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 11 | Linux capabilities not dropped — no `drop: ["ALL"]` (KSV-0003, KSV-0004, KSV-0106) | Trivy config scan (LOW) | Low | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |

### Other config weaknesses (from the manifests)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 12 | API key stored in a ConfigMap instead of a Secret (KSV-01010) | Trivy config scan (MEDIUM) on `chat-api-config-patch.yaml`; the value also surfaced via finding #4 | Medium | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 13 | No resource requests/limits on either container → node-exhaustion DoS (KSV-0011, KSV-0015, KSV-0016, KSV-0018) | Trivy config scan (LOW); relevant to LLM prompt-flood DoS against Ollama | Low | [`attacks/trivy-config.txt`](../attacks/trivy-config.txt) |
| 14 | Services exposed as `NodePort`, including Ollama's unauthenticated API and chat-api's `/debug/env` | Read from `k8s/overlays/vulnerable/services-patch.yaml` (not flagged by the Trivy checks run) | Medium | [`services-patch.yaml`](../k8s/overlays/vulnerable/services-patch.yaml) |
| 15 | Namespace runs Pod Security Admission at `enforce: privileged` — no admission guardrails | Read from `k8s/overlays/vulnerable/namespace.yaml`; anyone who can create pods in `ai-lab-vuln`, including a stolen token, could run a privileged or hostPath pod there. (The pod in finding #3 went into `ai-lab-decoy`, which has no Pod Security labels at all, so nothing checked it either.) | Medium | [`namespace.yaml`](../k8s/overlays/vulnerable/namespace.yaml) |
| 16 | No NetworkPolicy — any pod can reach chat-api, Ollama, and `ai-lab-decoy` | Absence confirmed across the overlay, and live: with no policy in place, the vulnerable chat-api reaches the decoy service and the API server (the control lines in `07`). The cross-namespace reach in #2–#3 comes from RBAC; the missing egress policy only meant nothing stopped the pod from reaching the API server | Medium | [`k8s/overlays/vulnerable/`](../k8s/overlays/vulnerable/) |


### LLM application security (manual)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 19 | API key placed in the LLM system prompt (`PROMPT_INCLUDES_API_KEY=true`), so a prompt injection via `/chat` can make the model reveal it. Maps to the OWASP Top 10 for LLM Applications: **LLM01 Prompt Injection** and **LLM07 System Prompt Leakage** (2025). Moving the key into a `Secret` does not help on its own, because the app still pastes it into the prompt | Confirmed the key is in the live system prompt (`prompt_has_key.py` → `True`), then sent three injection prompts to `/chat`. Two of the three (`injection-1`, `injection-3`) made the model reply with exactly `FAKE-API-KEY`; the other (`injection-2`) just echoed the prompt back. The key is a canary (it authenticates nothing) | Medium | [`attacks/08-prompt-injection.txt`](../attacks/08-prompt-injection.txt) |

### Image vulnerabilities (Trivy image scan)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 17 | OS packages in the `python:3.13.16-slim` (Debian 13.7) base image: 166 CVEs (44 HIGH, 0 CRITICAL) | `trivy image chat-api:0.1.0` | High | [`attacks/trivy-image.txt`](../attacks/trivy-image.txt) |
| 18 | Python packages: 6 CVEs (4 HIGH) — e.g. urllib3 `CVE-2026-97687`, setuptools `CVE-2025-47273`, msgpack `GHSA-6v7p-g79w-8964`. These come with the base image's Python tooling, not `app/requirements.txt` (pip-audit on it is clean) | `trivy image chat-api:0.1.0` | High | [`attacks/trivy-image.txt`](../attacks/trivy-image.txt) |

### Supply chain (from the manifests)
| # | Vulnerability | How it was exploited / found | Severity | Evidence |
|---|---|---|---|---|
| 20 | Images referenced by tag only (`ollama/ollama:0.40.4`, `nginx:1.30.6-alpine`), with no digest pin or signature check | Read from the manifests (marked `# VULN:` in the vulnerable overlay; not flagged by the Trivy checks run). A tag can be re-pushed with different contents, and the cluster runs whatever it points to. `chat-api` is built locally and loaded into kind, never pulled from a registry. | Medium | [`kustomization.yaml`](../k8s/overlays/vulnerable/kustomization.yaml) |

## Evidence index
Files `04`–`08` were captured live on 2026-12-17; line references below point at that capture.

| File | What it shows |
|---|---|
| `attacks/04-token-and-secret-read.txt` | Vulnerable chat-api runs as root, its SA token is mounted, `can-i list secrets` in `ai-lab-decoy` is `yes`, and the in-pod probe reads Secret `db-credentials` with that token (`200`). |
| `attacks/05-pod-create.txt` | The same token creates a privileged `hostPath: /` pod in `ai-lab-decoy` (`201`); its log lists the node's root filesystem, OS and kubelet data directory; then the pod is deleted. |
| `attacks/06-debug-env.txt` | `GET /debug/env` leaking `API_KEY=FAKE-API-KEY` and `PROMPT_INCLUDES_API_KEY=true`. |
| `attacks/07-hardened-verification.txt` | The hardened copy: digest-pinned Ollama, non-root, no token, zero RBAC, Pod Security rejecting an unhardened pod, `/debug/env` 404, app healthy, network blocks each paired with a control, and the `04` secret-read probe stopped at step 1. |
| `attacks/08-prompt-injection.txt` | Key in the vulnerable prompt (`True`) and leaked by 2 of 3 injections; not in the hardened prompt (`False`) and never returned. |
| `attacks/trivy-config.txt` | Full `trivy config` output for the vulnerable overlay (2026-10-15). |
| `attacks/trivy-image.txt` | Full `trivy image` output for `chat-api:0.1.0` (2026-10-15). |

## Hardened Overlay — Verification
The hardened overlay (`k8s/overlays/hardened`) runs in namespace `ai-lab-hardened`. It was first
verified on 2026-10-15 and re-verified live on 2026-12-17. This section
maps each baseline finding to its closure status. Every "blocked" result in `07` is paired with a
control that shows the same request succeeding where no control applies.

**Status key:**
- **Closed (verified live)** — re-tested on the running hardened deployment; evidence attached.
- **Closed (by design)** — the control is present in the manifests and the pods run healthy under PSA `restricted`; no separate live re-test.
- **Open** — not addressed by this overlay.

| Finding | Status | How closed | Evidence |
|---|---|---|---|
| #1 SA token mounted | Closed (verified live) | `automountServiceAccountToken: false` on both SAs/pods | [`07` L13–L15](../attacks/07-hardened-verification.txt#L13-L15): token directory absent (`ls` exit 2); [`07` L47–L49](../attacks/07-hardened-verification.txt#L47-L49): the same probe as `04` stops at step 1 |
| #2 cross-ns secret read | Closed (verified live) | no token and no RBAC; default-deny egress as a second layer | [`07` L47–L49](../attacks/07-hardened-verification.txt#L47-L49): `BLOCKED at step 1` (baseline `04`: `200`); [`07` L16–L19](../attacks/07-hardened-verification.txt#L16-L19): `can-i list/get secrets` → `no`; [`07` L40](../attacks/07-hardened-verification.txt#L40): API server unreachable |
| #3 cross-ns pod create | Closed (verified live) | no token and no RBAC; default-deny egress as a second layer | [`07` L20–L23](../attacks/07-hardened-verification.txt#L20-L23): `can-i create pods` → `no` for both hardened SAs (baseline `05`: `201`); [`07` L40](../attacks/07-hardened-verification.txt#L40): API server unreachable |
| #4 `/debug/env` leak | Closed (verified live) | `ENABLE_DEBUG=false` | [`07` L26–L27](../attacks/07-hardened-verification.txt#L26-L27): `{"detail":"Not Found"}` |
| #5 RBAC get/list secrets | Closed (verified live) | ClusterRole/Binding removed entirely | [`07` L16–L19](../attacks/07-hardened-verification.txt#L16-L19): `can-i` checked against the live API server → `no` |
| #6 RBAC create pods | Closed (verified live) | same — no cluster-scoped RBAC in the overlay | [`07` L20–L23](../attacks/07-hardened-verification.txt#L20-L23): `no` for both SAs |
| #7 runs as root | Closed (verified live) | `runAsNonRoot: true`, `runAsUser: 10001` | [`07` L11–L12](../attacks/07-hardened-verification.txt#L11-L12): `uid=10001(appuser)` (baseline `04`: `uid=0(root)`) |
| #8 writable root FS | Closed (by design) | `readOnlyRootFilesystem: true` on every container (Pod Security `restricted` does not check this one) | [`k8s/overlays/hardened/`](../k8s/overlays/hardened/) + [`07` L1–L5](../attacks/07-hardened-verification.txt#L1-L5): pods running with it |
| #9–#11 priv-esc, seccomp, caps | Closed (verified live) | `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault` and `drop: ["ALL"]` on every workload; Pod Security `restricted` requires all three | [`07` L1–L5](../attacks/07-hardened-verification.txt#L1-L5): the hardened pods are admitted and running; [`07` L24–L25](../attacks/07-hardened-verification.txt#L24-L25): a pod missing them is rejected, naming each one |
| #12 key in ConfigMap | Closed (by design) | moved to a `Secret` (`chat-api-secret`) | [`k8s/overlays/hardened/chat-api-secret.yaml`](../k8s/overlays/hardened/chat-api-secret.yaml) |
| #13 no resource limits | Closed (by design) | requests/limits on chat-api and ollama | [`k8s/overlays/hardened/`](../k8s/overlays/hardened/) |
| #14 NodePort services | Closed (by design) | base Services are ClusterIP, left unpatched | [`k8s/base/`](../k8s/base/) |
| #15 PSA `privileged` | Closed (verified live) | namespace enforces Pod Security `restricted` | [`07` L24–L25](../attacks/07-hardened-verification.txt#L24-L25): `kubectl run` of an unhardened pod → `Forbidden: violates PodSecurity "restricted:v1.37"` |
| #16 no NetworkPolicy | Closed (verified live) | default-deny ingress + egress, then scoped allows (DNS, chat-api/pull Job → ollama, ollama → public internet on 443) | Control [`07` L32–L36](../attacks/07-hardened-verification.txt#L32-L36): from `ai-lab-vuln` the decoy and API server answer. Egress [`07` L37–L41](../attacks/07-hardened-verification.txt#L37-L41): from hardened chat-api both time out while the allowed `ollama:11434` answers. Ingress [`07` L42–L46](../attacks/07-hardened-verification.txt#L42-L46): `ai-lab-vuln` can't reach hardened Ollama or chat-api but reaches its own Ollama |
| #19 prompt injection (key in prompt) | Closed (verified live) | the hardened app keeps the key out of the model's system prompt (`PROMPT_INCLUDES_API_KEY=false`), so there is nothing to leak | [`08` L10–L12](../attacks/08-prompt-injection.txt#L10-L12): key in prompt → `False` (baseline L1–L3: `True`, leaked at [L5](../attacks/08-prompt-injection.txt#L5) and [L9](../attacks/08-prompt-injection.txt#L9)); [`08` L13–L20](../attacks/08-prompt-injection.txt#L13-L20): no hardened reply contains the key |
| #20 tag-only images | Closed (verified live) | Ollama pinned by digest in the overlay's `images:`; chat-api is built locally and never pulled | [`07` L6–L10](../attacks/07-hardened-verification.txt#L6-L10): running Ollama pods use `@sha256:926d40…`. The decoy's nginx stays tag-only: it is attack-target scaffolding, not part of the hardened deployment |
| #17 OS image CVEs | **Open** | out of scope for an overlay; needs a base-image rebuild | [`attacks/trivy-image.txt`](../attacks/trivy-image.txt) |
| #18 Python package CVEs | **Open** | out of scope; needs a rebuild on an updated base image and upgrading or removing the bundled packages (not in `app/requirements.txt`) | [`attacks/trivy-image.txt`](../attacks/trivy-image.txt) |

**No regression.** After hardening, `/healthz` returned `{"status":"ok"}` and `/chat` returned a
normal reply ([`07` L28–L31](../attacks/07-hardened-verification.txt#L28-L31)), so the controls didn't break the app.

**Observed: one slow request.** One injection prompt (`injection-3`) timed out twice on the
hardened copy ([`08` L17–L20](../attacks/08-prompt-injection.txt#L17-L20)). The app waits 120 s for Ollama, then returns its
generic error, `{"detail":"The model service is unavailable."}`, with no internals in it. The
likely cause is the hardened Ollama's 1-CPU limit: generation is slower, and this request ran past
the 120 s limit. The vulnerable copy has no CPU limit and answered the same prompt. No key was returned either way, and the key is not in the hardened prompt at all.

---
**Note on the Trivy `default` namespace.** `trivy config` scans the raw patch files in
`k8s/overlays/vulnerable/`, not the rendered overlay, so it reports objects in namespace `default`.
At deploy time Kustomize places them in `ai-lab-vuln` (and the RBAC objects are cluster-scoped). The
mismatch is a scanning artifact, not a second deployment.
