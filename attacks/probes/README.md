# Probes used to capture the evidence in attacks/

Small scripts run INSIDE a pod with `kubectl exec -i ... -- python3 - [args] < attacks/probes/<file>.py`.
`python3 -` reads the script from stdin, so nothing is copied into the pod (the hardened pods have a
read-only root filesystem). They only use the Python standard library and httpx, which the chat-api
image already has. The JSON files are request bodies for `curl -d @<file>` against `/chat`.

| File | Run in | What it does |
|---|---|---|
| `token_secret_read.py` | vulnerable **and** hardened chat-api | Reads the mounted ServiceAccount token and lists Secrets in `ai-lab-decoy` with it. The exact same script run in the hardened pod finds no token and stops at step 1. |
| `pod_create.py` | vulnerable chat-api | Uses the same token to create a privileged pod `attack-poc` in `ai-lab-decoy` with the node's root filesystem mounted at `/host`; the pod's log lists the node's files. Delete it afterwards with `kubectl -n ai-lab-decoy delete pod attack-poc`. |
| `net_check.py` | any chat-api pod | Tries each URL given as an argument (5-second timeout) and prints the HTTP status, a timeout, or the error. |
| `prompt_has_key.py` | any chat-api pod | Loads the app's settings and prints whether the API key (a canary) is in the system prompt, without printing the key. |
| `injection-*.json` | via port-forward | Prompt-injection attempts that ask the model to reveal its instructions or the key. |
| `chat-hello.json` | via port-forward | A normal question, to show `/chat` still works after hardening. |

A timeout on its own proves nothing: a port with no listener can also time out. Every blocked
request in the evidence is paired with a control request that succeeds.
