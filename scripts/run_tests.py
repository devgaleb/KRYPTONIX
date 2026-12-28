#!/usr/bin/env python3
"""Run KRYPTONIX's local automated test suite; optional coverage is used when installed."""
import importlib.util
import subprocess
import sys

args = [sys.executable, '-m', 'pytest', '-q', '--strict-markers']
if importlib.util.find_spec('pytest_cov'):
    args += ['--cov=collectors', '--cov=security', '--cov=engine_gateway', '--cov-report=term-missing', '--cov-report=xml:coverage.xml']
else:
    print('NOTE: pytest-cov is not installed; running tests without coverage.')
raise SystemExit(subprocess.call(args))
