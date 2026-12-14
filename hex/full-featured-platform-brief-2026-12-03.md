# Full-Featured AI Reverse Engineering Platform — Brief (2026-12-03)

User direction (2026-12-03): the reverse platform must become a FULL-FEATURED
platform. It is AI, so it must do the whole job, not just guide or analyse
statically. Transform the current platform (v11/v12, 189 tools, 17 categories,
Seep seven gates G0–G6, Tier 0 local analysis) into a complete end-to-end
reverse engineering platform.

## What "full-featured" means

The platform must cover the COMPLETE reverse engineering workflow, end to
end, usable by Muse alone (the user never touches it, never supplies samples,
never tests). Every stage below must be a working capability, not a doc page.

1. **Sample intake** — Muse finds samples itself (APK, PE, ELF, DEX, Mach-O,
   scripts, firmware, GGUF). No user-supplied samples. Keep a sample library
   with hashes, sources, and prior results.
2. **Static analysis (Tier 0–1)** — already strong: PE/ELF/DEX/Mach-O parsing,
   hex view, strings, imports/exports, entropy, YARA. Keep and deepen.
3. **Dynamic analysis (Tier 2) — THE BIG GAP (G4)** — Frida instrumentation,
   emulation (Unicorn/QEMU), sandboxed execution, API/behavior tracing,
   network capture. Pure headless Linux has no dynamic path today; build one.
   Frida on UnCrackable (v14) is the first proof.
4. **Unpacking (v13)** — UPX and custom packers, dumped + rebuilt binaries,
   OEP recovery. Round 4 pe_packer work is the seed.
5. **Deobfuscation** — string decryption, control-flow recovery, identifier
   renaming, config extraction (C2, keys, URLs).
6. **Detection** — YARA rules + behavioral signatures generated from each
   sample; GGUF chat-template poisoning detection (from the Remcos round);
   packer/anti-analysis detection.
7. **Reporting** — auto-generated analysis report per sample (what it does,
   IOCs, C2, persistence, detection rules) + platform update proposals after
   every round.
8. **Self-improvement (the "AI" part)** — after every sample, the platform
   records what it could not do, adds the missing tool/capability, and
   re-runs the regression (19/19 must stay green). It learns, it does not
   just document.

## Priority order

1. Dynamic analysis (G4) — Frida + emulation + sandbox. This is the single
   biggest missing piece; without it the platform is static-only.
2. Unpacking (v13) + Frida on UnCrackable (v14).
3. Deobfuscation + detection-rule generation.
4. Sample library + reporting automation.
5. Keep regression 19/19 green throughout; every new capability gets a
   verification gate before it counts as done.

## Rules (unchanged)

- Platform is for Muse's own use. User never touches it, never supplies
  samples, never tests. Samples are found by Muse.
- Static analysis only for live malware (no execution, no C2 contact).
  Dynamic analysis runs only in an isolated sandbox, never on a live network.
- No subagents. Serial main loop + skills.
- Round 4 finishes first (proposals to platform-update-proposals-round4.md),
  then Remcos round 5, then this full-featured transformation is the main
  line. Do not drop the round 4 proposals.

## Deliverable for this brief

A versioned plan (v13 roadmap) in the platform-improve directory: what gets
built, in what order, with a verification gate per capability, and the first
working dynamic-analysis proof (Frida on UnCrackable L1) before any new
guide text.
