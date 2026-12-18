# k8s-ai-security-lab

A local Kubernetes lab (using [kind](https://kind.sigs.k8s.io/)) that runs a small LLM inference
service — [Ollama](https://ollama.com/) serving `qwen2.5:0.5b` behind a FastAPI `chat-api` — and
deploys it two ways for comparison: an **intentionally vulnerable** overlay and a **hardened** one,
built from a shared Kustomize base. The point is to demonstrate a realistic Kubernetes attack chain
against the vulnerable deployment and then show how specific, standard controls in the hardened
overlay close each step. Everything runs locally; all credentials in the repo are fake.

> [!WARNING]
> Run this only on a throwaway local cluster. The vulnerable overlay grants a cluster-wide role that
> can read every Secret in the cluster and create pods in any namespace, which is enough to take
> over a node. Never apply it to a shared or real cluster.

## Architecture

```
chat-api (FastAPI)  --HTTP-->  Ollama (qwen2.5:0.5b)      [the inference service, from k8s/base]
     |
     '-- POST /chat, GET /healthz, GET /debug/env

Deployed into one of two namespaces via Kustomize overlays:
  k8s/overlays/vulnerable  -> namespace ai-lab-vuln       (insecure on purpose)
  k8s/overlays/hardened    -> namespace ai-lab-hardened   (controls applied)

k8s/decoys -> namespace ai-lab-decoy                      (attack target, deployed separately)
  db-credentials Secret (fake) + a stand-in "postgres" Service/Deployment
```

- **chat-api** and **Ollama** are the application, defined once in `k8s/base/`.
- The **vulnerable** and **hardened** overlays patch that base differently; each deploys to its own
  namespace so both can run at the same time.
- The **decoy** namespace (`ai-lab-decoy`) is a separate target holding a fake database credential and
  a dummy service — what an attacker pivots to from a compromised `chat-api`.

## What's demonstrated

Against the **vulnerable** overlay (full detail and evidence in [`docs/findings.md`](docs/findings.md)).
The chain starts from an **assumed foothold**: the attacker already runs commands in the `chat-api`
pod. The app has no known remote-code-execution bug, so the lab simulates this with `kubectl exec`;
the question is what that one compromised pod is worth.

1. **SA token theft** — the `chat-api` pod mounts its ServiceAccount token.
2. **Cross-namespace secret read** — that token, bound to a cluster-wide ClusterRole, reads the
   `db-credentials` Secret in `ai-lab-decoy` (`200 OK`).
3. **Cross-namespace pod creation** — the same token creates a **privileged** pod in `ai-lab-decoy` (`201 Created`) that mounts the node root filesystem (`hostPath: /`) and reads the node's files: node-level compromise.

Separately, with no foothold at all: **debug endpoint leak** — `GET /debug/env` returns all
environment variables, including the API key.

And an AI-specific attack: the vulnerable app pastes its API key into the model's system prompt, so a
**prompt injection** through `/chat` can make the model reveal it (OWASP for LLM apps: LLM01 Prompt
Injection, LLM07 System Prompt Leakage). In the recorded run, 2 of 3 injection prompts got the model
to reply with the key.

The **hardened** overlay closes each one:

| Attack step | Control in the hardened overlay |
|---|---|
| SA token theft | `automountServiceAccountToken: false` on both ServiceAccounts/pods |
| Cross-namespace secret read | **No** ClusterRole/ClusterRoleBinding at all + default-deny-egress NetworkPolicy |
| Cross-namespace pod creation | same — confirmed by `kubectl auth can-i create pods` → `no` |
| Debug endpoint leak | `ENABLE_DEBUG=false`; API key moved to a `Secret` |
| Prompt injection pulling the API key | Hardened app keeps the key out of the model's prompt (`PROMPT_INCLUDES_API_KEY=false`); the key is a canary |
| (supporting) | restricted `securityContext`, resource limits, ClusterIP (not NodePort), namespace PSA `enforce: restricted` |

See [`docs/findings.md`](docs/findings.md) for the full baseline table (20 findings) and the
hardened-overlay verification section.

## Tech stack

kind · Calico CNI · Kustomize · Ollama · FastAPI · Trivy · kubectl

Versions (image tags; the hardened overlay pins Ollama by digest, and the kind node image is pinned
by digest): `python:3.13.16-slim`, `ollama/ollama:0.40.4`, `nginx:1.30.6-alpine` (decoy),
Tigera/Calico operator `v1.42.6`; Python deps `fastapi==0.143.1`, `uvicorn==0.54.0`, `httpx==0.28.1`.

## How to reproduce

**Prerequisites:** `kind` (v0.33.0 or newer, for the `kindest/node:v1.37.0` image), `kubectl`, and
Docker with at least 8 GB of memory (three nodes plus two copies of Ollama).

**1. Create the cluster and install the CNI** (default CNI is disabled so Calico can enforce
NetworkPolicy):

```bash
kind create cluster --config cluster/kind-config.yaml        # cluster name: ai-lab
# Install the Tigera operator v1.42.6 (the version shipped with Calico v3.32.2), then the pinned CRs:
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.32.2/manifests/tigera-operator.yaml
kubectl create -f cluster/custom-resources.yaml
kubectl get nodes          # wait until all 3 nodes are Ready
```

**2. Build the app image and load it into kind:**

```bash
docker build -t chat-api:0.2.0 app/
kind load docker-image chat-api:0.2.0 --name ai-lab
```

**3. Deploy the decoy target and an overlay:**

```bash
kubectl apply -k k8s/decoys                 # ai-lab-decoy (attack target)
kubectl apply -k k8s/overlays/vulnerable    # ai-lab-vuln
# and / or:
kubectl apply -k k8s/overlays/hardened      # ai-lab-hardened
```

The first `/chat` call is slow while Ollama pulls the model (a one-off Job downloads it onto a PVC).

**4. Verify** (condensed — full raw output is in `attacks/*.txt`; the in-pod scripts are in
[`attacks/probes/`](attacks/probes/)):

```bash
# Port-forward both copies (each in its own terminal)
kubectl -n ai-lab-vuln port-forward svc/chat-api 8080:80
kubectl -n ai-lab-hardened port-forward svc/chat-api 8081:80

# Vulnerable: token chain and leaks
kubectl -n ai-lab-vuln exec -i deploy/chat-api -- python3 - < attacks/probes/token_secret_read.py   # 200 + Secret
curl -s localhost:8080/debug/env                                                                     # leaks API_KEY
curl -s -X POST localhost:8080/chat -H "Content-Type: application/json" -d @attacks/probes/injection-1.json

# Hardened: no token, no permissions, no debug endpoint, key not in the prompt
kubectl -n ai-lab-hardened exec deploy/chat-api -- ls /var/run/secrets/kubernetes.io/serviceaccount/  # No such file
kubectl auth can-i list secrets --as=system:serviceaccount:ai-lab-hardened:chat-api -n ai-lab-decoy    # no
curl -s localhost:8081/debug/env                                                                     # {"detail":"Not Found"}
kubectl -n ai-lab-hardened exec -i deploy/chat-api -- python3 - < attacks/probes/prompt_has_key.py    # False

# Network: every blocked request is paired with a control that succeeds
kubectl -n ai-lab-vuln exec -i deploy/chat-api -- python3 - http://postgres.ai-lab-decoy.svc:5432/ https://kubernetes.default.svc/version < attacks/probes/net_check.py
kubectl -n ai-lab-hardened exec -i deploy/chat-api -- python3 - http://postgres.ai-lab-decoy.svc:5432/ https://kubernetes.default.svc/version http://ollama:11434/api/version < attacks/probes/net_check.py
kubectl -n ai-lab-vuln exec -i deploy/chat-api -- python3 - http://ollama.ai-lab-hardened.svc:11434/api/version http://chat-api.ai-lab-hardened.svc/healthz < attacks/probes/net_check.py
```

Expected: from `ai-lab-vuln` the decoy database and the API server answer; from `ai-lab-hardened` both
time out while `ollama:11434` (an allowed path) answers; and `ai-lab-vuln` can't reach into
`ai-lab-hardened` (default-deny ingress).

**5. Clean up** (removes the whole lab: nodes, workloads and the downloaded model):

```bash
kind delete cluster --name ai-lab
```

## Repo structure

```
app/                      FastAPI chat-api: main.py, Dockerfile, requirements.txt
cluster/                  kind cluster config + pinned Calico custom resources
k8s/base/                 shared, neutral manifests (chat-api + Ollama + model-pull Job)
k8s/overlays/vulnerable/  insecure patches; each weakness marked  # VULN:
k8s/overlays/hardened/    hardening patches; each control marked  # CONTROL:
k8s/decoys/               ai-lab-decoy: fake db-credentials Secret + stand-in service
attacks/                  evidence: trivy-*.txt scans, 04-08 attack/verification output
attacks/probes/           small scripts and request bodies used to capture that evidence
docs/findings.md          baseline findings table + hardened-overlay verification
```

## Status / scope

**Verified live on 2026-12-17.** Every attack was rerun against the vulnerable copy
(`attacks/04`–`06`, `08`), and `attacks/07` shows each one failing on the hardened copy, with a
control next to every blocked request. The line-by-line mapping is in
[`docs/findings.md`](docs/findings.md#hardened-overlay--verification).

The overlay-based hardening addresses findings #1–#16, #19 and #20 in `docs/findings.md`. **Image and dependency
CVEs (findings #17 and #18)** — OS packages in the base image and Python package CVEs reported by
Trivy — are a known open item and are **out of scope** for this overlay-based demonstration; closing
them requires rebuilding the image on an updated base and upgrading or removing the Python packages
bundled with it (they are not in `app/requirements.txt`), not a Kustomize
patch.

## How I built this
I built this lab using Claude Code as a pair programmer. It drafted manifests; I set the goals, ran the cluster and every attack and verification myself, and reviewed each change.
