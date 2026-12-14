# Hex upgrade round — 2026-12-09

## Delivered and measured

Added `tools/ios_ipa_triage.py` and regression case `ios.ipa.loon.static`. The command run was:

```sh
python3 tools/ios_ipa_triage.py loon-3.3.6.ipa -o work/ios-loon-extracted
```

Observed on the supplied IPA (38,238,186 bytes): bundle `com.ruikq.decar`, minimum iOS 14.0, executable `Loon`, one arm64 Mach-O slice, 97 load commands, FairPlay `DECRYPTED (cryptid=0)` from the encryption load command, 283 Objective-C class-name strings, 1,355 symbols, 18,344 printable strings of at least five bytes, and 140 broad secret/endpoint-hunt matches. No archived-expanded-entitlements.xcent was present in the app bundle. The hunt is intentionally broad; its matches include framework and Apple certificate URLs and require analyst review.

Independent parser check: LIEF 1.0.0 and the platform `work/macho_info.py` both parsed the executable and reported 97 load commands; the platform parser reported arm64 and its section/symbol tables. The regression item pins measured outputs on the real sample. Frida client is already 17.30.2 (`frida --version`). No upgrade was needed.

The live-device workflow remains design-only and untested pending Dopamine 4.0. Proposed authorized-device commands after jailbreak is available:

```sh
# From the workstation; replace IP and bundle path with the paired device values.
ssh root@IPHONE_IP 'frida-server --version; mkdir -p /var/tmp/hex-dump'
ssh root@IPHONE_IP 'frida-ps -Uai'
ssh root@IPHONE_IP 'frida -U -f com.ruikq.decar -l /var/tmp/hex-dump/dump-modules.js --no-pause'
scp -r root@IPHONE_IP:/var/tmp/hex-dump ./evidence/loon-device-dump/
sha256sum evidence/loon-device-dump/*
```

These commands have not been run and need adaptation to the final jailbreak/SSH setup and a reviewed Frida dumper. Do not treat them as validated operational instructions.

## Open gaps

No gap in the supplied list is being marked CLOSED in this round: except for the iOS capability above, this session did not implement and test the required 16 gap-specific capabilities. Updating their records to CLOSED would violate the tracker’s test requirement. The seven G4 gaps have these host limitations/evidence states:

- AES plaintext capture and DIVA behavioral capture: no successful run was performed in this round; the recorded blockers are emulator under triple-layered TCG and wedged guest after package-manager deadlock. They remain OPEN; no fresh timing/repro measurement was collected.
- Windows dynamic analysis: no native arm64 Wine loader was available in the recorded blocker; remains OPEN.
- Screenshot falsification, display topology and loopback capture: not implemented; remain OPEN.

The remaining proposals/capabilities also remain OPEN: P5 jadx encrypted nested archives; P26 source rebuild path; P27 unsigned vs signature mismatch; P28 decompiled-code secret hunt; P29 decompiled/source control; DEX shell unpacking; ELF unpacking/OEP; dumped-binary rebuild; generated YARA; GGUF template poisoning detection; per-sample report with not-covered section.

## Regression

The new regression was run with `python3 tests/run.py -k ios`: **1/1 passed** (2.51s). The full `python3 tests/run.py` run produced no output during the wait and was interrupted; therefore the requested full-suite pass/total is **not available** in this session.
