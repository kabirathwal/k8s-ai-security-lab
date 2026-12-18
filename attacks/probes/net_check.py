"""Try each URL given on the command line and print what happened.

Usage (inside a pod): python3 - URL [URL ...] < net_check.py
"""

import socket
import sys

import httpx

TIMEOUT_SECONDS = 5

print("from pod:", socket.gethostname())
for url in sys.argv[1:]:
    try:
        # verify=False: the hardened pods have no CA bundle mounted. This only checks reachability.
        r = httpx.get(url, timeout=TIMEOUT_SECONDS, verify=False)  # nosec B501
        print(f"{url} -> HTTP {r.status_code}")
    except httpx.TimeoutException:
        print(f"{url} -> TIMEOUT (no answer in {TIMEOUT_SECONDS} s)")
    except httpx.HTTPError as exc:
        print(f"{url} -> ERROR {type(exc).__name__}: {exc}")
