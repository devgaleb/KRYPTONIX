#!/usr/bin/env python3
"""Visible Linux auditd dispatcher. Reads audit.log; never changes audit policy."""
import argparse, json, socket, time, urllib.request
from pathlib import Path

def parse_record(line):
    # Preserve the original audit record. Full ausearch/audit parser can be plugged in.
    if not line.startswith("type="):
        return None
    return {"source":"linux-auditd","host":socket.gethostname(),
            "category":"linux_audit","action":line.split()[0][5:],
            "attributes":{"raw_record":line.rstrip()[:12000]}}

def send(url, event):
    data=json.dumps(event).encode()
    req=urllib.request.Request(url+"/api/v2/ingest",data=data,
        headers={"Content-Type":"application/json"},method="POST")
    with urllib.request.urlopen(req,timeout=5) as r: return r.status

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--log",default="/var/log/audit/audit.log")
    ap.add_argument("--gateway",default="http://127.0.0.1:8788")
    args=ap.parse_args()
    path=Path(args.log)
    if not path.exists(): raise SystemExit(f"Audit log not found: {path}; configure auditd separately.")
    print(f"Watching {path}; Ctrl-C to stop. No audit policy changes are made.")
    with path.open(errors="replace") as f:
        f.seek(0,2)
        while True:
            line=f.readline()
            if not line: time.sleep(.25); continue
            event=parse_record(line)
            if event:
                try: send(args.gateway,event)
                except Exception as exc: print("Delivery failed:",exc)
if __name__=="__main__": main()
