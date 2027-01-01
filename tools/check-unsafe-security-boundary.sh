#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
python3 - "$ROOT" <<'PY'
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
files = [
    root / "kernel/northstar-kernel-core/src/agent_contract.rs",
    root / "kernel/northstar-kernel-core/src/evidence.rs",
    root / "kernel/northstar-arm64-boot/src/main.rs",
]
unsafe_block = re.compile(r"\bunsafe\s+(?:\{|fn|trait|extern)")
failed = False
for path in files:
    text = path.read_text()
    hits = [i + 1 for i, line in enumerate(text.splitlines()) if unsafe_block.search(line)]
    print(f"{path.relative_to(root)}: unsafe_blocks={len(hits)} lines={hits}")
    if hits:
        failed = True
if failed:
    raise SystemExit("non-HAL security surface contains unsafe code")
print("UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0")
PY
