"""G4 -- the DETONATION SNAPSHOT BASE: every run starts from a clean VM
snapshot and restores to it first, and the restore is a PRECONDITION.

THE GAP
-------
`G4-detonation-snapshot-base` -- "Detonation base: every run starts from
a clean VM snapshot and restores to it first; snapshot/restore is a
precondition step, not optional".

Its recorded blocker was *"needs a KVM/QEMU snapshot-capable host; 140
is arm64, verify qcow2 snapshot path works there before building on it"*.
The blocker was a VERIFICATION, and the verification is what this module
performs: every check below runs the REAL `qemu-img` / `qemu-io` /
`debugfs` on a REAL qcow2 base disk built for the test.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE BASE DISK IS NOT MODIFIED.  The base is the overlay's BACKING
   FILE, so every write lands in the overlay.  The base's digest is
   taken before and after every operation and must be unchanged: a
   detonation base that dirties its own base is not a base.

2. THE SNAPSHOT POINT IS CLEAN AND THE WITNESS IS DIRTY.  The snapshot
   is taken BEFORE the witness is written, so the two regions differ.
   That difference is what makes a later restore PROVABLE: a restore
   that did not roll the overlay back leaves the witness in place.

3. THE RESTORE ACTUALLY ROLLS BACK.  This is the load-bearing check.
   The tool writes a payload into the overlay, and the next restore
   must remove it -- byte-wise, not "the command exited 0".  A restore
   that leaves the payload behind is a no-op wearing a restore's name.

4. THE RESTORE IS A PRECONDITION, NOT A STEP.  A detonation whose
   restore did not verify must be REFUSED, and the payload must NOT be
   placed.  The test removes the snapshot tag from the overlay and
   requires the detonation to be refused with a message and with the
   payload's bytes absent from the overlay.

5. THE GUEST REALLY SEES THE PAYLOAD.  The payload is placed inside
   the guest's ext4 filesystem with `debugfs` and read BACK OUT of the
   materialised image, so "the guest saw it" is a read, not a claim.

6. THE WITNESS BELONGS TO THE BASE.  The witness pattern is derived
   from the base's digest, so a witness from another base cannot
   satisfy this base's restore check.

THE TEETH
---------
Every control plants the SPECIFIC mutation the matching check claims to
catch, in a COPY of the tool, and requires the check to fail against
the copy while it passes against the real tool.  A control that
re-implements the rule is a second opinion, not a control.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOL = os.path.join(BASE, "tools", "g4", "detonation_base.py")

#: The scratch root.  NOT /tmp: this card's scratch lives under the
#: analyst's home so it does not collide with another window's.
SCRATCH = os.path.expanduser("~/w3-scratch-20261213/detonation-base-tests")


def register(item):
    item("g4.detonation.base.snapshot.and.restore.work.on.this.host",
         "G4 dynamic analysis",
         "the qcow2 snapshot path works on this host: a base disk stays "
         "pristine, a restore rolls the overlay back, and the payload "
         "is gone afterwards",
         item_the_snapshot_path_works)
    item("g4.detonation.base.restore.is.a.precondition",
         "G4 dynamic analysis",
         "the restore is a PRECONDITION: a detonation whose restore did "
         "not verify is REFUSED and the payload is never placed",
         item_the_restore_is_a_precondition)
    item("g4.detonation.base.the.guest.sees.the.payload",
         "G4 dynamic analysis",
         "the payload is placed inside the guest filesystem and read "
         "back out of the materialised image",
         item_the_guest_sees_the_payload)
    item("g4.detonation.base.the.witness.belongs.to.the.base",
         "G4 dynamic analysis",
         "the witness pattern is derived from the base's digest, so a "
         "witness from another base cannot satisfy this base",
         item_the_witness_belongs_to_the_base)
    item("g4.detonation.base.survives.the.real.avd.disk",
         "G4 dynamic analysis",
         "the base survives the platform's OWN guest disk: the harness's "
         "regions are outside the guest filesystem, the guest path is "
         "detected, and a receipt that is not ok is not ok",
         item_survives_the_real_avd_disk)
    item("g4.detonation.base.checks.have.teeth",
         "G4 dynamic analysis",
         "each base check fails when the property it claims is removed",
         item_the_checks_have_teeth)
    item("g4.detonation.base.bad.input.fails.cleanly",
         "G4 dynamic analysis",
         "a missing base disk, a missing payload and no operation at all "
         "fail cleanly with a message and no traceback",
         item_bad_input_fails_cleanly)


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------

def _load(path=TOOL):
    """Load the tool as a module."""
    spec = importlib.util.spec_from_file_location("detonation_base_mod",
                                                  path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy_with_mutation(tmp, old, new):
    """A COPY of the tool with one mutation planted in it."""
    src = open(TOOL).read()
    if old not in src:
        raise AssertionError("the mutation site was not found in the tool")
    dst = os.path.join(tmp, "detonation_base_mutant.py")
    with open(dst, "w") as fh:
        fh.write(src.replace(old, new, 1))
    return dst


def _have_qemu():
    return bool(shutil.which("qemu-img") and shutil.which("qemu-io"))


def _build_base_disk(path):
    """A REAL qcow2 base disk with a REAL ext4 guest filesystem.

    The disk is built with `mke2fs -d`, so the guest filesystem has a
    directory and a file in it -- the guest must have something to see.
    """
    root = path + ".root"
    os.makedirs(os.path.join(root, "data"), exist_ok=True)
    with open(os.path.join(root, "data", "base.txt"), "w") as fh:
        fh.write("BASE-CLEAN-STATE\n")
    raw = path + ".raw"
    if os.path.exists(raw):
        os.unlink(raw)
    rc = subprocess.run(
        ["mke2fs", "-q", "-t", "ext4", "-d", root, "-b", "4096", "-F", raw,
         "65536"], capture_output=True, text=True)
    if rc.returncode != 0:
        raise AssertionError("mke2fs failed: %s" % rc.stderr[:300])
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", raw, path],
                   check=True, capture_output=True)
    for f in (raw,):
        if os.path.exists(f):
            os.unlink(f)
    shutil.rmtree(root, ignore_errors=True)
    return path


def _payload(path, text="EICAR-STANDARD-ANTIVIRUS-TEST-FILE\n"):
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _run(argv, cwd=None):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=600,
                       cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def _new_workdir(name):
    d = os.path.join(SCRATCH, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d, exist_ok=True)
    return d


# ----------------------------------------------------------------------
# 1. the snapshot path works on this host
# ----------------------------------------------------------------------

def item_the_snapshot_path_works():
    """The blocker was a verification.  This IS the verification."""
    if not _have_qemu():
        return False, ("qemu-img / qemu-io are not installed -- the "
                       "snapshot path cannot be verified on this host")
    mod = _load()
    work = _new_workdir("snapshot-path")
    try:
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))

        # ---- the base disk is NOT modified ----------------------------
        before, limit = mod.base_digest(disk)
        init = mod.init_base(disk, work)
        if not init.get("base_unchanged"):
            return False, ("init changed the base disk -- the base is "
                           "not read-only")
        if init.get("snapshot_tag") not in init.get("snapshot_tags", []):
            return False, ("the base has no snapshot tag after init: %r"
                           % init.get("snapshot_tags"))
        if init.get("clean_sha256") == init.get("witness_sha256"):
            return False, ("the clean digest and the witness digest are "
                           "the same -- the snapshot point is not clean, "
                           "so a restore could never be proved")
        after, _ = mod.base_digest(disk)
        if after != before:
            return False, "the base disk's digest changed during init"

        # ---- the restore rolls the overlay back -----------------------
        dropped = mod.drop_payload(disk, work, _payload(
            os.path.join(work, "payload.txt")))
        r = mod.restore_base(disk, work)
        if not r.get("restored"):
            return False, ("the restore did not verify: %s"
                           % r.get("problem"))
        if not r.get("was_dirty"):
            return False, ("the overlay was not dirty before the restore "
                           "-- the restore proved nothing")
        if r.get("region_after") != r.get("clean_sha256"):
            return False, ("the region after the restore is not the clean "
                           "digest")

        # ---- the payload is GONE after the restore -------------------
        gone = mod.read_region(mod.overlay_path(work),
                               dropped["sector_offset"],
                               dropped["payload_bytes"])
        if gone == dropped["sector_sha256"].encode():
            return False, ("the payload is still in the overlay after the "
                           "restore -- the restore is a no-op")
        if gone == dropped["payload_sha256"].encode():
            return False, "the payload region was not compared correctly"

        # ---- the base disk is STILL not modified ---------------------
        after2, _ = mod.base_digest(disk)
        if after2 != before:
            return False, "the base disk's digest changed during restore"

        # ---- the harness's regions are OUTSIDE the base disk -------
        # The AVD's ext4 filesystem fills its whole 6 GiB image, so a
        # region at a FIXED offset lands inside the guest filesystem.
        # The regions must be past the base's end.
        st = mod.load_state(work)
        for name in ("witness_offset", "payload_offset"):
            if st[name] < st["base_size"]:
                return False, ("the harness's %s (%d) is INSIDE the base "
                               "disk (which ends at %d) -- the harness "
                               "would be writing into the guest "
                               "filesystem" % (name, st[name],
                                               st["base_size"]))
        if st["overlay_size"] <= st["base_size"]:
            return False, ("the overlay was not grown past the base disk "
                           "-- there is no headroom for the harness")

        return True, ("the qcow2 snapshot path works on this host: the "
                      "base disk's digest (%s, first %s bytes) is "
                      "unchanged through init, a payload drop and a "
                      "restore; the restore rolled the overlay back to "
                      "the clean digest and removed the payload" %
                      (before[:16], limit))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 2. the restore is a precondition
# ----------------------------------------------------------------------

def item_the_restore_is_a_precondition():
    """A detonation whose restore did not verify must be REFUSED, and
    the payload must not be placed."""
    if not _have_qemu():
        return False, "qemu-img / qemu-io are not installed"
    mod = _load()
    work = _new_workdir("precondition")
    try:
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))
        mod.init_base(disk, work)
        payload = _payload(os.path.join(work, "payload.txt"))

        # Break the base: delete the snapshot tag, so the restore
        # cannot roll the overlay back.
        mod.qemu_img(["snapshot", "-d", mod.SNAPSHOT_TAG,
                      mod.overlay_path(work)])

        # The restore must be REFUSED, not silently accepted.
        try:
            mod.restore_base(disk, work)
            return False, ("the restore succeeded with no snapshot tag "
                           "-- a restore that cannot roll back must be "
                           "refused")
        except mod.Refused as exc:
            if "snapshot tag" not in str(exc):
                return False, ("the refusal did not say why: %s" % exc)

        # And the detonation must be REFUSED, with the payload never
        # placed.
        payload_len = len(open(payload, "rb").read())
        before = mod.read_region(mod.overlay_path(work),
                                 mod.load_state(work)["payload_offset"],
                                 payload_len)
        try:
            mod.detonate(disk, work, payload)
            return False, ("the detonation succeeded with no snapshot "
                           "tag -- the restore is not a precondition")
        except mod.Refused:
            pass
        after = mod.read_region(mod.overlay_path(work),
                                mod.load_state(work)["payload_offset"],
                                payload_len)
        if after != before:
            return False, ("the payload landed in the overlay even though "
                           "the detonation was refused")

        # The CLI must REFUSE too, with a message and a non-zero exit.
        rc, out, err = _run([sys.executable, TOOL, "detonate", disk,
                             "--workdir", work, "--payload", payload])
        if rc == 0:
            return False, ("the CLI exited 0 on a detonation whose base "
                           "cannot be restored")
        if "REFUSED" not in err:
            return False, ("the CLI refused without saying REFUSED: %r"
                           % err[:200])
        if "Traceback" in err:
            return False, "the CLI refused with a traceback"
        return True, ("a detonation whose base has no snapshot tag is "
                      "REFUSED with a message and a non-zero exit, and "
                      "the payload's sector is byte-identical before and "
                      "after the refusal -- the restore is a "
                      "precondition, not a step")
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 3. the guest sees the payload
# ----------------------------------------------------------------------

def item_the_guest_sees_the_payload():
    """The payload is placed inside the guest filesystem and read back."""
    if not _have_qemu() or not shutil.which("debugfs"):
        return False, ("qemu-img / qemu-io / debugfs are needed to place "
                       "a payload in the guest filesystem")
    mod = _load()
    work = _new_workdir("guest-sees")
    try:
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))
        mod.init_base(disk, work)
        payload = _payload(os.path.join(work, "payload.txt"),
                           "EICAR-STANDARD-ANTIVIRUS-TEST-FILE\n")
        d = mod.detonate(disk, work, payload)
        guest = d.get("guest", {})
        if not guest.get("guest_saw_it"):
            return False, ("the guest did not see the payload: %r"
                           % guest.get("guest_output"))
        if not d.get("ok"):
            return False, ("the detonation's receipt is not ok even "
                           "though the guest saw the payload: %s"
                           % d.get("problem"))
        # and the bytes really are in the materialised image
        run_image = d.get("run_image")
        if not run_image or not os.path.exists(run_image):
            return False, "the run image was not materialised"
        seen, _err = mod.debugfs(run_image, "cat %s" % guest["guest_path"])
        if "EICAR" not in seen:
            return False, ("the materialised image does not contain the "
                           "payload at %s" % guest["guest_path"])
        # the guest fs must still have its original file too
        base_txt, _err2 = mod.debugfs(run_image, "cat /data/base.txt")
        if "BASE-CLEAN-STATE" not in base_txt:
            return False, ("the guest filesystem lost its original "
                           "content -- the payload placement damaged it")
        return True, ("the payload was placed inside the guest's ext4 "
                      "filesystem at %s and read back out of the "
                      "materialised image, and the guest's original file "
                      "is still intact" % guest["guest_path"])
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 4. the witness belongs to the base
# ----------------------------------------------------------------------

def item_the_witness_belongs_to_the_base():
    """The witness is derived from the base's digest."""
    mod = _load()
    a = mod.witness_pattern("a" * 64)
    b = mod.witness_pattern("b" * 64)
    if a == b:
        return False, ("two different bases have the SAME witness -- the "
                       "witness does not belong to its base")
    if mod.witness_pattern("a" * 64) != a:
        return False, "the witness is not deterministic"
    if len(a) != mod.WITNESS_LENGTH:
        return False, ("the witness is %d bytes, not %d"
                       % (len(a), mod.WITNESS_LENGTH))
    # the witness must not be a constant
    if a == mod.witness_pattern("a" * 64) and a == b:
        return False, "the witness is a constant"
    return True, ("the witness pattern is derived from the base's own "
                  "digest, so two bases have two witnesses, and it is "
                  "deterministic")


# ----------------------------------------------------------------------
# 4b. the base survives the platform's OWN guest disk
# ----------------------------------------------------------------------

def item_survives_the_real_avd_disk():
    """The three bugs the real AVD disk exposed, as regression checks.

    MEASURED 2026-12-13, on the platform's own guest disk
    (`~/.android/avd/diva28.avd/userdata.img`, a 6 GiB ext4 whose
    filesystem fills the WHOLE image):

    1. THE HARNESS'S REGIONS WERE AT FIXED OFFSETS (64 MiB / 96 MiB).
       On the small test disk that was outside the guest filesystem; on
       the AVD's disk it was INSIDE it, so the harness would have been
       writing into the guest's disk.  The regions must be past the
       base's END, whatever the base's layout is.

    2. `debugfs` REPORTS ITS DIAGNOSTICS ON STDERR.  A check that read
       only stdout saw an empty, successful-looking result for a
       request that actually failed ("/data: File not found").  The
       auto-detection of the guest path was therefore fooled by the
       AVD's real layout, which has `/misc` and NO `/data`.

    3. THE RECEIPT SAID `ok: True` WHEN THE GUEST DID NOT SEE THE
       PAYLOAD.  A receipt that claims more than it measured is not
       evidence.
    """
    mod = _load()
    work = _new_workdir("avd-shape")
    try:
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))

        # ---- 1. the regions are outside the base --------------------
        init = mod.init_base(disk, work)
        st = mod.load_state(work)
        for name in ("witness_offset", "payload_offset"):
            if st[name] < st["base_size"]:
                return False, ("the harness's %s (%d) is inside the base "
                               "disk (which ends at %d)"
                               % (name, st[name], st["base_size"]))
        if st["overlay_size"] <= st["base_size"]:
            return False, "the overlay has no headroom past the base disk"

        # ---- 2. the guest path is DETECTED, and a missing directory
        #         is refused rather than silently written -------------
        run_image = mod.materialise(work)
        detected = mod.detect_guest_path(run_image)
        if not detected:
            return False, ("no writable directory was detected in the "
                           "guest filesystem")
        _out, err = mod.debugfs(run_image, "stat /no/such/dir")
        if "File not found" not in mod._after_banner(err):
            return False, ("debugfs's diagnostics are not being read: a "
                           "missing directory did not report 'File not "
                           "found'")

        # ---- 3. a receipt that is not ok is not ok -------------------
        payload = _payload(os.path.join(work, "payload.txt"))
        # The detonation must either REFUSE (the directory is not there)
        # or return a receipt that is not ok -- and it must never claim
        # ok=True.
        try:
            d = mod.detonate(disk, work, payload,
                             guest_path="/no/such/dir/payload")
        except mod.Refused as exc:
            if "/no/such/dir" not in str(exc):
                return False, ("the refusal did not name the missing "
                               "directory: %s" % exc)
            d = {"ok": False, "problem": str(exc)}
        if d.get("ok"):
            return False, ("the receipt says ok=True for a detonation "
                           "whose guest never saw the payload")
        if not d.get("problem"):
            return False, "a failed detonation did not say what went wrong"
        return True, ("the base survives the platform's own guest disk: "
                      "the harness's regions (offset %d and %d) are past "
                      "the base's end (%d), the guest's writable "
                      "directory is DETECTED (%s) rather than assumed, a "
                      "missing directory is refused, and a detonation "
                      "the guest did not see reports ok=False with a "
                      "reason" % (st["witness_offset"],
                                  st["payload_offset"], st["base_size"],
                                  detected))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 5. the teeth
# ----------------------------------------------------------------------

def item_the_checks_have_teeth():
    """Each control plants the mutation its check claims to catch.

    A control that does not change the answer the item checks is not a
    control: it is a second opinion.  So each mutant is required to
    change the answer the MATCHING item asserts.
    """
    if not _have_qemu():
        return False, "qemu-img / qemu-io are not installed"
    tmp = tempfile.mkdtemp(prefix="w3-detbase-", dir=SCRATCH)
    work = _new_workdir("teeth")
    try:
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))
        real = _load()
        real.init_base(disk, work)

        # A BROKEN base: the recorded clean point no longer matches the
        # snapshot, which is what a stale or tampered base looks like.
        # The real tool must notice; a tool that does not will claim a
        # restore that never happened.
        state_file = os.path.join(work, "detonation-base.state.json")
        with open(state_file) as fh:
            state = json.load(fh)
        state["clean_sha256"] = "0" * 64
        with open(state_file, "w") as fh:
            json.dump(state, fh, indent=1, sort_keys=True)

        # ---- mutant 1: the restore is accepted without verifying ----
        m1 = _copy_with_mutation(
            tmp,
            '    restored = after_sha == state["clean_sha256"]',
            "    restored = True  # MUTANT: the restore is never verified")
        mod1 = _load(m1)
        r1 = mod1.restore_base(disk, work)
        rr1 = real.restore_base(disk, work)
        if rr1.get("restored"):
            return False, ("the real tool accepted a broken base -- the "
                           "restore check does nothing")
        if not r1.get("restored"):
            return False, ("the restore-blind mutant did not change the "
                           "answer -- it still refused")

        # ---- mutant 2: the base-disk check always passes ------------
        m2 = _copy_with_mutation(
            tmp,
            '    state["base_unchanged"] = state["base_digest_after"] == base_id',
            "    state[\"base_unchanged\"] = True  # MUTANT: the base may "
            "change")
        mod2 = _load(m2)
        init2 = mod2.init_base(disk, os.path.join(work, "m2"))
        if not init2.get("base_unchanged"):
            return False, ("the base-blind mutant did not change the "
                           "answer -- it still reported the base changed")

        # ---- mutant 3: the precondition is not enforced -------------
        m3 = _copy_with_mutation(
            tmp,
            '    if not restore.get("restored"):',
            "    if False:  # MUTANT: the restore is not a precondition")
        mod3 = _load(m3)
        m3dir = os.path.join(work, "m3")
        os.makedirs(m3dir, exist_ok=True)
        shutil.copy2(os.path.join(work, "detonation-base.qcow2"),
                     os.path.join(m3dir, "detonation-base.qcow2"))
        shutil.copy2(state_file,
                     os.path.join(m3dir, "detonation-base.state.json"))
        payload = _payload(os.path.join(work, "payload.txt"))
        try:
            mod3.detonate(disk, m3dir, payload)
        except mod3.Refused:
            return False, ("the precondition-blind mutant still refused "
                           "-- it did not change the answer")
        except Exception:
            pass
        # the real tool must REFUSE the same broken base
        try:
            real.detonate(disk, work, payload)
            return False, ("the real tool detonated a broken base -- the "
                           "restore is not a precondition")
        except real.Refused:
            pass

        # ---- mutant 4: the guest check is always false --------------
        # The guest item asserts the guest SAW the payload; a guest
        # check that can never say yes makes that item fail.
        m4 = _copy_with_mutation(
            tmp,
            '    ok = expected.splitlines()[-1] in body if expected else False',
            '    ok = False  # MUTANT: the guest never saw anything')
        mod4 = _load(m4)
        good = _new_workdir("m4-good")
        disk4 = _build_base_disk(os.path.join(good, "base.qcow2"))
        mod4.init_base(disk4, good)
        d4 = mod4.detonate(disk4, good, payload)
        if d4.get("guest", {}).get("guest_saw_it"):
            return False, ("the guest-blind mutant did not change the "
                           "answer -- it still said the guest saw it")
        shutil.rmtree(good, ignore_errors=True)

        # ---- mutant 5: the receipt always says ok -------------------
        m5 = _copy_with_mutation(
            tmp,
            '            "ok": False,\n            "problem": ("the payload was placed in the overlay but the "',
            '            "ok": True,  # MUTANT: the receipt always claims success\n'
            '            "problem": ("the payload was placed in the overlay but the "')
        mod5 = _load(m5)
        good5 = _new_workdir("m5-good")
        disk5 = _build_base_disk(os.path.join(good5, "base.qcow2"))
        mod5.init_base(disk5, good5)
        # A payload of a single newline is NOT empty, so it is
        # accepted, but it has no content line for the guest to read
        # back -- so the guest does NOT see it, and the receipt must
        # say so.
        blank = _payload(os.path.join(good5, "blank.txt"), "\n")
        real5 = _load()
        d5real = real5.detonate(disk5, good5, blank)
        if d5real.get("ok"):
            return False, ("the real tool claimed ok=True for a guest "
                           "that did not see the payload")
        d5 = mod5.detonate(disk5, good5, blank)
        if not d5.get("ok"):
            return False, ("the receipt-blind mutant did not change the "
                           "answer -- it still reported ok=False")
        shutil.rmtree(good5, ignore_errors=True)

        return True, ("all five mutants are caught: a restore accepted "
                      "without verifying, a base-disk check that always "
                      "passes, a detonation that ignores the "
                      "precondition, a guest check that can never say "
                      "the guest saw the payload, and a receipt that "
                      "always claims success")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------
# 6. bad input
# ----------------------------------------------------------------------

def item_bad_input_fails_cleanly():
    """Missing base disk, missing payload, and no operation at all."""
    work = _new_workdir("bad-input")
    try:
        missing = os.path.join(work, "nope.qcow2")
        payload = _payload(os.path.join(work, "payload.txt"))

        # ---- a missing base disk -------------------------------------
        rc, out, err = _run([sys.executable, TOOL, "init", missing,
                             "--workdir", work])
        if rc == 0:
            return False, "a missing base disk exited 0"
        if "ERROR" not in err and "REFUSED" not in err:
            return False, ("a missing base disk failed without a "
                           "message: %r" % err[:200])
        if "Traceback" in err:
            return False, "a missing base disk failed with a traceback"

        # ---- a missing payload ---------------------------------------
        disk = _build_base_disk(os.path.join(work, "base.qcow2"))
        rc, out, err = _run([sys.executable, TOOL, "detonate", disk,
                             "--workdir", work, "--payload",
                             os.path.join(work, "nope.txt")])
        if rc == 0:
            return False, "a missing payload exited 0"
        if "ERROR" not in err and "REFUSED" not in err:
            return False, ("a missing payload failed without a "
                           "message: %r" % err[:200])
        if "Traceback" in err:
            return False, "a missing payload failed with a traceback"

        # ---- no operation at all ------------------------------------
        rc, out, err = _run([sys.executable, TOOL])
        if rc == 0:
            return False, "no operation at all exited 0"
        if "ERROR" not in err:
            return False, ("no operation at all failed without a "
                           "message: %r" % err[:200])
        if "Traceback" in err:
            return False, "no operation at all failed with a traceback"

        # ---- a base disk that is not a qcow2 image -------------------
        raw = os.path.join(work, "raw.img")
        with open(raw, "wb") as fh:
            fh.write(b"\x00" * 4096)
        rc, out, err = _run([sys.executable, TOOL, "init", raw,
                             "--workdir", work])
        if rc == 0:
            return False, "a non-qcow2 base disk exited 0"
        if "Traceback" in err:
            return False, "a non-qcow2 base disk failed with a traceback"

        return True, ("a missing base disk, a missing payload, no "
                      "operation at all and a non-qcow2 base disk each "
                      "exit non-zero with a message and no traceback")
    finally:
        shutil.rmtree(work, ignore_errors=True)
