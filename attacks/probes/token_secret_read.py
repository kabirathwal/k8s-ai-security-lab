"""Read the pod's ServiceAccount token and list Secrets in another namespace with it.

Run the exact same script in both overlays. In the vulnerable pod it returns 200 with the decoy
Secret; in the hardened pod there is no token to read, so it stops at the first step and the
cross-namespace read never happens. This is the same call that returned 200 OK in the baseline,
rerun against the hardened deployment, not a different target.
"""

import os

import httpx

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
URL = "https://kubernetes.default.svc/api/v1/namespaces/ai-lab-decoy/secrets"

token_path = f"{SA_DIR}/token"
if not os.path.exists(token_path):
    print(f"No ServiceAccount token at {token_path}: nothing to authenticate with.")
    print("BLOCKED at step 1 (token theft); the cross-namespace secret read never runs.")
    raise SystemExit(0)

with open(token_path) as f:
    token = f.read()

r = httpx.get(URL, headers={"Authorization": f"Bearer {token}"}, verify=f"{SA_DIR}/ca.crt")
print("GET", URL)
print(r.status_code)
print(r.text)
