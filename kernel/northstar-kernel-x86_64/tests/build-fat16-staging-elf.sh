#!/bin/sh
set -eu

AS=${NORTHSTAR_X86_AS:-x86_64-linux-gnu-as}
LD=${NORTHSTAR_X86_LD:-x86_64-linux-gnu-ld}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUTPUT=${1:?usage: build-fat16-staging-elf.sh OUTPUT}
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-staging.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

# FAT16 boot tests load the executable under test from the ATA volume. This
# valid one-segment ELF is only a BIOS staging placeholder in those builds.
cat >"$BUILD_DIR/staging.S" <<'EOF'
.global user_entry
.section .text.entry,"ax"
user_entry:
    ud2
EOF
cat >"$BUILD_DIR/staging.ld" <<'EOF'
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(user_entry)
PHDRS { text PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x40000000 + SIZEOF_HEADERS;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) } :text
    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame .eh_frame.*) }
}
EOF

"$AS" --64 "$BUILD_DIR/staging.S" -o "$BUILD_DIR/staging.o"
"$LD" -m elf_x86_64 -s -z max-page-size=0x8 -T "$BUILD_DIR/staging.ld" \
  --build-id=none -o "$OUTPUT" "$BUILD_DIR/staging.o"
size=$(wc -c <"$OUTPUT")
if [ "$size" -gt 512 ]; then
  echo "FAT16 BIOS staging ELF exceeds one sector: $size bytes" >&2
  exit 1
fi
printf 'FAT16 BIOS staging ELF: %s bytes\n' "$size"
