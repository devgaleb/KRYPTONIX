#!/usr/bin/env python3
"""Read-only local KRYPTONIX health check."""
import json, sys, urllib.request

BASE = "http://127.0.0.1:8788/api/v2"
def get(path):
    with urllib.request.urlopen(BASE + path, timeout=3) as response:
        return json.loads(response.read())

def main():
    try:
        health = get("/health")
        overview = get("/overview")
        ledger = get("/evidence/verify")
        engines = get("/engines")["items"]
    except Exception as exc:
        print("FAIL: gateway unavailable:", exc)
        return 2
    checks = {
        "gateway": bool(health.get("ok")),
        "database": overview.get("database") == "connected",
        "evidence_chain": bool(ledger.get("valid")),
        "engine_registry": len(engines) >= 5,
        "loopback_only": overview.get("network_exposure") == "loopback-only"
    }
    for name, ok in checks.items():
        print(("PASS" if ok else "FAIL") + " " + name)
    print("Evidence records checked:", ledger.get("checked", 0))
    return 0 if all(checks.values()) else 1

if __name__ == "__main__":
    sys.exit(main())
