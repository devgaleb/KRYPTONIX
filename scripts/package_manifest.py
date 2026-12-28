#!/usr/bin/env python3
"""Create SHA-256 manifest for a release directory, excluding the manifest itself."""
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
items = {}
for path in sorted(root.rglob("*")):
    if path.is_file() and path.name != "SHA256SUMS.json" and not any(
        part in {".git", "node_modules", "__pycache__", ".venv"} for part in path.parts
    ):
        rel = path.relative_to(root).as_posix()
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        items[rel] = h.hexdigest()
(root / "SHA256SUMS.json").write_text(json.dumps(items, indent=2) + "\n")
print(f"Manifest created for {len(items)} files.")
