#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-core.XXXXXX")
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

rustc --edition=2024 --deny warnings --crate-name northstar_kernel_core \
  --crate-type lib "$ROOT/src/lib.rs" -o "$TMP/libnorthstar_kernel_core.rlib"

# The dispatcher has no public identity argument. An external safe caller must
# not be able to construct the kernel-minted trap context it requires.
cat > "$TMP/untrusted_caller.rs" <<'RS'
use northstar_kernel_core::SyscallContext;

fn main() {
    let _forge = SyscallContext::from_kernel_current_task;
}
RS
if rustc --edition=2024 --deny warnings \
  --extern "northstar_kernel_core=$TMP/libnorthstar_kernel_core.rlib" \
  "$TMP/untrusted_caller.rs" -o "$TMP/untrusted-caller" 2>"$TMP/forgery.err"; then
  echo "unexpectedly allowed an external safe caller to forge syscall context" >&2
  exit 1
fi
if ! grep -q "private" "$TMP/forgery.err"; then
  cat "$TMP/forgery.err" >&2
  echo "context forgery check failed for an unexpected reason" >&2
  exit 1
fi
printf '%s\n' "external safe syscall-context construction rejected"

cat > "$TMP/untrusted_arch_context.rs" <<'RS'
use northstar_kernel_core::SyscallContext;

fn main() {
    let _forge = SyscallContext::from_arch_current_task(1);
}
RS
if rustc --edition=2024 --deny warnings \
  --extern "northstar_kernel_core=$TMP/libnorthstar_kernel_core.rlib" \
  "$TMP/untrusted_arch_context.rs" -o "$TMP/untrusted-arch-context" 2>"$TMP/arch-forgery.err"; then
  echo "unexpectedly allowed an external safe caller to mint an architecture trap context" >&2
  exit 1
fi
if ! grep -q "unsafe" "$TMP/arch-forgery.err"; then
  cat "$TMP/arch-forgery.err" >&2
  echo "architecture context safety check failed for an unexpected reason" >&2
  exit 1
fi
printf '%s\n' "external safe architecture-context construction rejected"

rustc --edition=2024 --deny warnings --test \
  "$ROOT/src/lib.rs" -o "$TMP/kernel-core-tests"
"$TMP/kernel-core-tests"
