# Northstar Assimilative Agent OS — Phase 0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` or subagent-driven development to implement this plan task-by-task. Each task is small and independently verifiable.

**Goal:** Define and publish an accurate, security-bounded architecture for a Northstar Agent OS layer that can take over the user experience on Android while Android remains the host platform.

**Architecture:** Keep the Northstar runtime/control plane as the authority for Agent identity, policy, task lifecycle and audit. Treat `northstar-kernel` as a userspace execution supervisor over the host Linux kernel. The first Android target is a managed-device shell/DPC running without root Agent workloads; an AOSP system-image integration is a later gate, not an implied current capability.

**Tech Stack:** Markdown architecture docs, existing Northstar documentation build/verification, Android public APIs (DevicePolicyManager, dedicated-device Home/Lock Task) for the follow-on emulator spike. No Android build dependency is added in Phase 0.

## Global Constraints

- Base branch: `main` at `a36864a84bc28b04a4dbe037ee38b4e7da96cdf7`.
- This phase changes documentation only; it does not implement a new kernel, Android app, DPC, root broker, system image or firmware.
- Never grant an LLM, MCP server or Agent worker default root; privileged platform actions must be brokered by narrow host-owned operations.
- Do not unlock, wipe, flash, or change boot partitions on a physical device; Phase 1 uses an emulator.
- Distinguish existing capabilities, proposed capabilities and unimplemented long-term ideas in every status statement.
- Do not claim that AOSP, Linux namespaces, a root process, or `northstar-kernel` alone constitutes a Northstar-owned general-purpose OS.

---

### Task 1: Add the Android-hosted Agent OS architecture charter

**Files:**
- Create: `docs/architecture/northstar-assimilative-agent-os.zh-CN.md`

**Interfaces:**
- Consumes: current README, `northstar-kernel` README, Agent OS kernel architecture doc, platform strategy doc, Android official dedicated-device and architecture docs.
- Produces: canonical definitions for Host OS, Northstar Agent OS, Northstar Execution Kernel, Privileged Broker and Agent Workload; three integration modes M1/M2/M3; the security red lines and phase gates.

- [x] **Step 1: Record the verified current boundary and distinguish it from the proposal.**

  The architecture document must state that `northstar-kernel` is a userspace process supervisor and that M1 Android managed-device integration is proposed, not shipped.

- [x] **Step 2: Record the three integration modes and the recommended first target.**

  M1 is a managed-device shell/DPC using Android APIs. M2 is a Northstar-integrated AOSP-based system image. M3 is an independent guest/dual-boot/self-developed OS effort requiring its own project and hardware plan.

- [x] **Step 3: Record root and approval boundaries.**

  Root may be considered only for a trusted, isolated platform supervisor; it is never the default identity for model-directed workloads. Elicitation accept or UI approval is not identity proof.

- [x] **Step 4: Verify source links and consistency.**

  Run `python3 tests/docbuild.py verify` from repository root. Confirm the four primary-source links resolve in the browser and keep all unimplemented features labelled as proposals.

**Acceptance:** The doc defines “assimilation” as a Northstar user/control layer over a still-running Host OS, distinguishes a custom Android distribution from a self-developed OS kernel, and names at least one testable gate before any system-image work.

---

### Task 2: Reconcile the user-facing product description with the architecture charter

**Files:**
- Modify: `README.md`
- Modify: `docs/README.zh-CN.md`
- Modify: `docs/current-status.md`
- Modify: `components/northstar-kernel/README.md`
- Modify: `docs/architecture/agent-os-kernel.zh-CN.md`

**Interfaces:**
- Consumes: the definitions and capability table from `docs/architecture/northstar-assimilative-agent-os.zh-CN.md`.
- Produces: one consistent public description of the present product and future Android integration.

- [x] **Step 1: Read each target document and identify only current-state wording.**

  Do not rewrite historical dated reports. Do not change package names or API names.

- [x] **Step 2: State the current product truth in the English README.**

  Describe Northstar as an Agent OS control/execution layer hosted by Linux today; explicitly say it does not replace the host OS or own a boot chain/hardware drivers. Preserve the current programming-agent functionality and link the new architecture document.

- [x] **Step 3: Mirror the essential scope in the Simplified Chinese README.**

  Preserve existing translated feature claims. Add the current-vs-proposed boundary and link to the architecture document; do not imply Android integration has shipped.

- [x] **Step 4: Update the current-status snapshot and kernel README.**

  `current-status.md` must label Android/DPC integration and an independent kernel as unimplemented. The kernel README must call `northstar-kernel` a userspace process/execution supervisor and distinguish optional Linux confinement from a complete OS/container/VM.

- [x] **Step 5: Reconcile the Agent OS kernel architecture version summary.**

  Use the code-backed current feature set and label any step-level resume or namespace additions that are not in current main. Keep dated test counts explicitly tied to their historical run date.

- [x] **Step 6: Run documentation verification and inspect the diff.**

  Run `python3 tests/docbuild.py verify`, then `git diff --check` and `git diff --stat`. Expected: documentation checks pass; only the five named current-state documents change in this task.

**Acceptance:** README, Chinese README, current-status and kernel docs agree that Northstar is currently a Linux-hosted Agent OS layer, not a standalone OS; Android M1 remains proposed until an emulator demo and tests exist.

---

### Task 3: Gate the Android M1 emulator prototype

This is a separate implementation slice and must not be merged into Task 2.

**Files planned for the later slice:**
- Create: `examples/android-assimilative-shell/README.md`
- Create: an Android Gradle project containing one custom Home app and a minimal Device Policy Controller receiver
- Create: Android unit tests for policy state mapping and explicit refusal paths
- Create: emulator smoke script that provisions only a disposable emulator and verifies Home/Lock Task behavior

**Interfaces:**
- Consumes: Android’s `DevicePolicyManager` and dedicated-device Home/Lock Task APIs; Northstar’s existing run/policy model only through an explicitly documented adapter boundary.
- Produces: an unprivileged Android shell prototype that can show Northstar status and launch an allowed Agent UI; it does not grant arbitrary system or root commands.

- [x] **Step 1: Check for Android SDK, Java and emulator availability before creating the project.**

  Use `command -v java`, `command -v adb`, `command -v emulator`, inspect `ANDROID_HOME`/`ANDROID_SDK_ROOT` by presence only, and report exact missing tools. Do not install a large SDK into iSH.

  **Observed 2026-12-22 in this iSH environment:** Java, Gradle, ADB and Android Emulator are absent; `ANDROID_HOME` and `ANDROID_SDK_ROOT` are unset. Android project implementation and emulator tests are blocked here; no APK or runtime capability is claimed. Resume this task on a host with a pinned Android SDK and disposable emulator.

- [ ] **Step 2: If the toolchain is available, create the smallest Android app/DPC prototype.**

  The Home activity must show whether it is in Device Owner/Lock Task mode. The DPC may permit only the Northstar Home package and an explicit exit/recovery route. No code path invokes `su`, `sh` as root, `setprop`, writes boot/system partitions, or grants root to the Agent runtime.

- [ ] **Step 3: Add failing tests for policy admission and recovery before implementation.**

  Tests must cover: unmanaged device refused for kiosk policy; permitted Home package enters Lock Task; unlisted package denied; DPC unavailable/error is explicit; a test-only exit path restores the emulator to a usable launcher.

- [ ] **Step 4: Run Android unit tests and a disposable-emulator smoke test.**

  Verify the app runs as an ordinary application UID. Capture `dumpsys device_policy` and Activity/task state as evidence. If no emulator exists, do not mark the prototype complete and do not substitute screenshots or static code inspection for runtime evidence.

**Acceptance:** Northstar can own the user-facing Home/Agent entry on a disposable managed emulator while Android remains the actual host OS, and no Agent worker runs as root. This proves M1 only; it does not prove M2/M3 or full OS functionality.

## Phase boundary

Phase 0 creates the architecture charter and reconciles current-state product docs. Phase 1 is the isolated Android emulator spike. AOSP system-image integration, bootloader changes, custom kernel work and physical-device installation require a separate plan, hardware/toolchain inventory, recovery procedure and explicit user confirmation before any destructive device operation.
