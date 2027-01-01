"""Compare built plugins with the committed ones and confirm every recipe is in the payload."""
import re
import sys
from pathlib import Path

new_root, old_root, recipes = map(Path, sys.argv[1:4])


def files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


new, old = files(new_root), files(old_root)
missing = sorted(set(old) - set(new))
print(f"built {len(new)} files, committed {len(old)} files")
print("only in build:", sorted(set(new) - set(old)))
print("missing from build:", missing)
for name in sorted(set(new) & set(old)):
    if new[name] != old[name]:
        print(f"changed: {name} ({len(old[name])} -> {len(new[name])} bytes)")

payload, old_payload = new["AC8_VR-Features.bin"], old["AC8_VR-Features.bin"]
found = re.findall(r"p(\d+)_bytes\[\]=\{([^}]*)\}", recipes.read_text(encoding="utf-8"))
patterns = {int(i): bytes(int(v, 16) for v in body.split(",")) for i, body in found}
absent = [i for i, data in sorted(patterns.items()) if data not in payload]
added = [i for i, data in sorted(patterns.items()) if data not in old_payload]
print(f"recipes: {len(patterns)}, absent from build: {absent}")
print("recipes not in the committed payload:", added)
sys.exit(1 if missing or absent or not patterns else 0)
