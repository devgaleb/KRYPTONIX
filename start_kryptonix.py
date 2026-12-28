#!/usr/bin/env python3
"""Start the local KRYPTONIX intelligence API and Vite dashboard."""
import os, shutil, signal, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
DASH=ROOT/'dashboard'
if not (DASH/'node_modules').exists():
 print('Dashboard dependencies are missing. Run: cd dashboard && npm install')
 raise SystemExit(2)
npm='npm.cmd' if os.name=='nt' else 'npm'
if os.name=='nt':
 api=subprocess.Popen([sys.executable,'engine_gateway.py'],cwd=ROOT,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
 ui=subprocess.Popen('npm run dev',cwd=DASH,shell=True,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
else:
 api=subprocess.Popen([sys.executable,'engine_gateway.py'],cwd=ROOT)
 ui=subprocess.Popen([npm,'run','dev'],cwd=DASH)
print('KRYPTONIX API: http://127.0.0.1:8788')
print('KRYPTONIX dashboard: http://127.0.0.1:5173')
print('Press Ctrl+C to stop both services.')
try:
 while api.poll() is None and ui.poll() is None: time.sleep(.5)
except KeyboardInterrupt: pass
finally:
 for proc in (ui,api):
  if proc.poll() is None: proc.terminate()
 for proc in (ui,api):
  try: proc.wait(timeout=5)
  except subprocess.TimeoutExpired: proc.kill()
