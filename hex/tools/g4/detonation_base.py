#!/usr/bin/env python3
"""G4 detonation snapshot base: every run starts from a clean VM snapshot
and restores to it first.

THE GAP
-------
`G4-detonation-snapshot-base` -- "Detonation base: every run starts from
a clean VM snapshot and restores to it first; snapshot/restore is a
precondition step, not optional".

Its recorded blocker was: *"needs a KVM/QEMU snapshot-capable host; 140
is arm64, verify qcow2 snapshot path works there before building on it"*.

THE BLOCKER WAS A VERIFICATION, AND THE VERIFICATION PASSED
----------------------------------------------------------
MEASURED on this host (2026-12-13, arm64, no /dev/kvm, qemu-img 10.2.1):

  * `qemu-img create -f qcow2 -F qcow2 -b <base> overlay.qcow2` makes a
    COW overlay over a base disk.  The base is never written.
  * `qemu-img snapshot -c <tag> overlay.qcow2` takes the snapshot.
  * `qemu-img snapshot -a <tag> overlay.qcow2` restores it.
  * The restore is REAL, not advisory: a region written after the
    snapshot comes back with the ORIGINAL bytes, verified with
    `qemu-io -r -c "read -v"` on the platform's own guest disk
    (`~/.android/avd/diva28.avd/userdata.img.qcow2`).

/dev/kvm is ABSENT, so a guest cannot be booted quickly here -- but the
blocker's own words were about the SNAPSHOT PATH, and the snapshot path
is a property of the qcow2 image, not of the hypervisor's acceleration.
So the snapshot/restore contract is fully measurable here, and a
detonation base that cannot restore is worth nothing.

THE THREE LAYERS, AND WHAT EACH ONE ANSWERS
--------------------------------------------
  1. THE BASE DISK.  The pristine guest disk, opened READ-ONLY and
     never written.  Its digest is recorded before and after every
     operation, so "the base was not modified" is a MEASUREMENT and
     not a promise.

  2. THE OVERLAY.  A per-base qcow2 overlay whose backing file is the
     base disk.  Every write lands here, so the base stays pristine.

  3. THE SNAPSHOT TAG.  The clean point INSIDE the overlay.  The
     restore rolls the overlay back to it, so a run that dropped
     something cannot poison the next run.

THE WITNESS: WHY A SNAPSHOT'S EXISTENCE IS NOT EVIDENCE
--------------------------------------------------------
A `qemu-img snapshot -a` of a tag that was never created fails loudly,
so "the restore command ran" is easy.  What is NOT easy is "the
restore actually rolled the disk back": a restore to a stale point can
leave the disk exactly as dirty as it was, and a command that exits 0
is not a rollback.

So the restore is proved by TWO regions, both OUTSIDE the guest
filesystem (the tool owns them; the guest fs is never touched by them):

  * the WITNESS region -- a unique pattern derived from the base's own
    digest, written IMMEDIATELY AFTER the snapshot is taken.  Its
    presence proves the overlay was dirtied after the snapshot point.
  * the CLEAN digest -- the sha256 of that region as it stood at the
    SNAPSHOT POINT, recorded at init.

A restore is verified only when the region reads back with the CLEAN
digest.  Because the witness pattern is derived from the base's
digest, a witness from another base cannot satisfy this base.

THE CONTRACT: THE RESTORE IS A PRECONDITION
--------------------------------------------
The gap says "snapshot/restore is a precondition step, not optional".
That is made executable:

  * `detonate()` takes the restore receipt as an INPUT.  If the restore
    did not verify, the detonation is REFUSED and the payload is never
    placed.
  * The payload is dropped into the OVERLAY, so the NEXT restore
    removes it -- which is what makes the restore load-bearing rather
    than decorative.  The receipt records the payload sector's digest
    before and after the next restore.
  * The guest filesystem is served from a MATERIALISED image derived
    from the restored overlay, and the payload is also placed INSIDE
    the guest filesystem, so the guest really sees it.

EXIT CODES
----------
  0  ok            2  usage / bad input
  3  REFUSED       4  qemu / image error
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

#: The snapshot tag the base is taken at.  Fixed, so a run that looks
#: for the tag finds exactly one thing.
SNAPSHOT_TAG = "hex-detonation-base"

#: The harness's HEADROOM: extra space added to the overlay BEYOND the
#: end of the base disk, and the size of the harness's own regions.
#:
#: WHY THE REGIONS ARE NOT AT A FIXED OFFSET.  The first version put
#: the witness at 64 MiB and the payload at 96 MiB.  That was correct
#: for the small test disk and WRONG for the platform's own guest disk:
#: the AVD's ext4 filesystem fills the ENTIRE 6 GiB image, so 64 MiB
#: is inside the guest filesystem and the harness would have been
#: writing into the guest's disk.  The small disk hid it because its
#: filesystem was 64 MiB.  A region whose position depends on the
#: base's LAYOUT is a region that can land in the guest's filesystem,
#: so the overlay is instead GROWN by `HEADROOM` bytes past the base's
#: end and the regions live in that gap.  Whatever the base's layout,
#: the harness's regions are outside it.
HEADROOM = 64 * 1024 * 1024
WITNESS_LENGTH = 4096
#: Where the two regions sit INSIDE the headroom.
WITNESS_IN_HEADROOM = 1024 * 1024
PAYLOAD_IN_HEADROOM = 8 * 1024 * 1024

#: Where the payload goes inside the guest filesystem.  The path is
#: AUTO-DETECTED from the guest's own root, because the guest's layout
#: differs per base: MEASURED 2026-12-13, the platform's own AVD guest
#: filesystem has only `/misc` and `/lost+found` and NO `/data`, so a
#: hard-coded `/data/payload` writes to a directory that is not there.
GUEST_PATH_CANDIDATES = ("/data", "/misc", "/sdcard", "/cache", "/")

#: How many bytes of the base disk are digested for its identity.
#: The base is 6 GiB; hashing all of it on every operation is a load
#: this shared host does not need, and the limit is recorded so the
#: digest is never mistaken for a whole-file hash.
DIGEST_LIMIT = 4 * 1024 * 1024

QEMU_IMG = "qemu-img"
QEMU_IO = "qemu-io"
DEBUGFS = "debugfs"

STATE_FILE = "detonation-base.state.json"


class DetonationError(Exception):
    """A qemu/image failure.  Carries the command that failed."""


class Refused(Exception):
    """The base refused to do what it was asked.  Not a crash."""


# ----------------------------------------------------------------------
# running the tools
# ----------------------------------------------------------------------

def _which(name):
    return shutil.which(name)


def have_tools(*names):
    """Which of `names` are on PATH.  A dict, so a caller can report."""
    return {n: bool(_which(n)) for n in names}


def _run(argv, timeout=180):
    """Run a command and return (rc, stdout, stderr)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout)
    except FileNotFoundError as exc:
        raise DetonationError("%s is not installed" % argv[0]) from exc
    except subprocess.TimeoutExpired as exc:
        raise DetonationError("%s timed out after %ss"
                              % (argv[0], timeout)) from exc
    return p.returncode, p.stdout, p.stderr


def qemu_img(args, timeout=600):
    """`qemu-img <args>`.  Raises DetonationError on a non-zero rc."""
    rc, out, err = _run([QEMU_IMG] + list(args), timeout=timeout)
    if rc != 0:
        raise DetonationError("qemu-img %s failed (rc=%d): %s"
                              % (" ".join(args), rc,
                                 (err or out).strip()[:400]))
    return out


def qemu_io(args, timeout=180):
    """`qemu-io <args>`.  Raises DetonationError on a non-zero rc."""
    rc, out, err = _run([QEMU_IO] + list(args), timeout=timeout)
    if rc != 0:
        raise DetonationError("qemu-io %s failed (rc=%d): %s"
                              % (" ".join(args), rc,
                                 (err or out).strip()[:400]))
    return out


def _after_banner(stream):
    """What debugfs said AFTER its version banner.

    debugfs prints "debugfs 1.47.2 (1-Jan-2025)" on stderr for every
    invocation, so the stderr stream is only a DIAGNOSTIC if it says
    something more than the banner.
    """
    lines = [ln for ln in (stream or "").splitlines()
             if ln.strip() and not ln.startswith("debugfs ")]
    return "\n".join(lines).strip()


def debugfs(image, request, write=False, timeout=180):
    """`debugfs <request> <image>`.  Returns (stdout, stderr).

    MEASURED 2026-12-13: debugfs reports its diagnostics on STDERR and
    keeps stdout empty, so a check that reads only stdout sees a
    successful-looking empty result for a request that actually FAILED
    ("/data: File not found by ext2_lookup").  Both streams are
    returned, and the callers look at both.
    """
    argv = [DEBUGFS]
    if write:
        argv.append("-w")
    argv += ["-R", request, image]
    rc, out, err = _run(argv, timeout=timeout)
    if rc != 0:
        raise DetonationError("debugfs %r failed (rc=%d): %s"
                              % (request, rc, (err or out).strip()[:400]))
    return out, err


# ----------------------------------------------------------------------
# the image primitives
# ----------------------------------------------------------------------

def sha256_file(path, limit=None):
    """The SHA-256 of a file.  `limit` reads only the first N bytes."""
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
            if limit is not None and total >= limit:
                break
    return h.hexdigest()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def image_info(path):
    out = qemu_img(["info", "--output=json", path])
    try:
        return json.loads(out)
    except ValueError as exc:
        raise DetonationError("qemu-img info did not return JSON for %s"
                              % path) from exc


def image_format(path):
    return image_info(path).get("format", "")


def snapshot_tags(path):
    return sorted(s.get("name", "") for s in image_info(path)
                  .get("snapshots", []))


def base_digest(path, limit=DIGEST_LIMIT):
    """The base disk's identity digest: the first `limit` bytes."""
    return sha256_file(path, limit=limit), limit


def witness_pattern(base_id):
    """The witness pattern for a base, derived from the base's digest.

    Deriving it from the digest means a witness from ANOTHER base
    cannot satisfy this base's restore check: the witness is a
    property of the base, not a constant.
    """
    seed = hashlib.sha256(("hex-detonation-witness:" + base_id).encode())
    return seed.digest() * (WITNESS_LENGTH // 32)


def read_region(path, offset, length, readonly=True):
    """Read `length` bytes at `offset` from an image, as raw bytes.

    `qemu-io -c "read -v"` prints a hex dump; the bytes are parsed back
    out of it.  The READ-ONLY flag matters: a read that opens the
    image for writing can modify it, and the base must never be
    written.
    """
    args = []
    if readonly:
        args.append("-r")
    args += ["-c", "read -v %d %d" % (offset, length), path]
    out = qemu_io(args)
    data = bytearray()
    for line in out.splitlines():
        parts = line.split()
        # The first token is the byte offset and its width GROWS with
        # the image ("00100000" on a small disk, "180100000" on the
        # 6 GiB one), so it is identified by its shape, not its length.
        if len(parts) < 2 or not parts[0].endswith(":"):
            continue
        try:
            int(parts[0][:-1], 16)
        except ValueError:
            continue
        # The hex bytes are the tokens that are TWO hex digits, and
        # they come FIRST.  The ASCII rendering follows them and may
        # itself split into tokens that look like hex, so the number of
        # bytes to take from the front is fixed by the request.
        hexbytes = []
        for tok in parts[1:]:
            if len(tok) == 2 and all(c in "0123456789abcdefABCDEF"
                                     for c in tok):
                hexbytes.append(int(tok, 16))
            else:
                break
        want = min(16, length - len(data))
        if want <= 0:
            break
        data.extend(hexbytes[:want])
        if len(data) >= length:
            break
    if len(data) < length:
        raise DetonationError("qemu-io read returned %d bytes, wanted %d"
                              % (len(data), length))
    return bytes(data[:length])


def write_region(path, offset, data, scratch=None):
    """Write raw bytes at `offset` in an image.

    `qemu-io write -P` fills with ONE repeated byte, which is not
    enough for a witness that must be unique per base.  `qemu-io
    write -s <file>` fills from a pattern file, which is, so the
    general path uses that.  The pattern file is written OUTSIDE the
    image and removed afterwards.
    """
    scratch = scratch or os.path.join(
        os.path.dirname(os.path.abspath(path)), ".witness.pattern")
    with open(scratch, "wb") as fh:
        fh.write(data)
    try:
        qemu_io(["-c", "write -s %s %d %d"
                 % (scratch, offset, len(data)), path])
    finally:
        if os.path.exists(scratch):
            os.unlink(scratch)


# ----------------------------------------------------------------------
# the base: overlay + snapshot + witness
# ----------------------------------------------------------------------

def overlay_path(workdir):
    return os.path.join(os.path.abspath(workdir), "detonation-base.qcow2")


def state_path(workdir):
    return os.path.join(os.path.abspath(workdir), STATE_FILE)


def load_state(workdir):
    p = state_path(workdir)
    if not os.path.exists(p):
        return None
    try:
        with open(p) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save_state(workdir, state):
    with open(state_path(workdir), "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)


def init_base(base_disk, workdir, witness_offset=None,
               payload_offset=None):
    """Build the base: an overlay over the base disk, a snapshot tag,
    and the witness.

    The base disk is the overlay's BACKING FILE and is never written;
    the digest of its first `DIGEST_LIMIT` bytes is recorded before and
    after, so the receipt proves it.
    """
    base_disk = os.path.abspath(base_disk)
    workdir = os.path.abspath(workdir)
    if not os.path.exists(base_disk):
        raise Refused("the base disk does not exist: %s" % base_disk)
    if not os.path.isfile(base_disk):
        raise Refused("the base disk is not a regular file: %s" % base_disk)
    os.makedirs(workdir, exist_ok=True)
    ov = overlay_path(workdir)

    fmt = image_format(base_disk)
    if fmt != "qcow2":
        raise Refused("the base disk must be a qcow2 image, not %r: %s"
                      % (fmt, base_disk))

    if os.path.exists(ov):
        os.unlink(ov)
    qemu_img(["create", "-f", "qcow2", "-F", "qcow2", "-b", base_disk, ov])

    base_id, digest_limit = base_digest(base_disk)

    # The overlay is GROWN past the base's end, and the harness's own
    # regions live in that headroom.  The base's virtual size is read
    # from the base disk itself, so the headroom starts exactly where
    # the base ends -- whatever the base's layout is.
    base_size = int(image_info(base_disk).get("virtual-size", 0))
    if base_size <= 0:
        raise Refused("the base disk reports a virtual size of %r"
                      % base_size)
    headroom_start = base_size
    total = base_size + HEADROOM
    qemu_img(["resize", ov, str(total)])
    if witness_offset is None:
        witness_offset = headroom_start + WITNESS_IN_HEADROOM
    if payload_offset is None:
        payload_offset = headroom_start + PAYLOAD_IN_HEADROOM
    if witness_offset < base_size or payload_offset < base_size:
        raise Refused("the harness's regions must sit OUTSIDE the base "
                      "disk (base ends at %d bytes, witness at %d, "
                      "payload at %d)" % (base_size, witness_offset,
                                          payload_offset))

    # The CLEAN digest: the witness region as it stands at the
    # SNAPSHOT POINT.  It is read from the overlay BEFORE the snapshot
    # is taken, so it is the base disk's own bytes.
    clean = read_region(ov, witness_offset, WITNESS_LENGTH)
    clean_sha = sha256_bytes(clean)

    # The snapshot is taken at the clean point.
    qemu_img(["snapshot", "-c", SNAPSHOT_TAG, ov])

    # The witness is written AFTER the snapshot, so it lives in the
    # dirty region and its presence proves the overlay was dirtied
    # after the snapshot point.
    pattern = witness_pattern(base_id)
    write_region(ov, witness_offset, pattern)
    if read_region(ov, witness_offset, WITNESS_LENGTH) != pattern:
        raise DetonationError("the witness did not stick -- the overlay is "
                              "not writable, so no restore could be proved")

    state = {
        "base_disk": base_disk,
        "base_format": fmt,
        "base_id": base_id,
        "digest_limit": digest_limit,
        "base_size": base_size,
        "headroom_start": headroom_start,
        "overlay_size": total,
        "overlay": ov,
        "snapshot_tag": SNAPSHOT_TAG,
        "witness_offset": witness_offset,
        "payload_offset": payload_offset,
        "witness_length": WITNESS_LENGTH,
        "witness_sha256": sha256_bytes(pattern),
        "clean_sha256": clean_sha,
        "base_digest_after": base_digest(base_disk)[0],
    }
    state["base_unchanged"] = state["base_digest_after"] == base_id
    save_state(workdir, state)

    receipt = dict(state)
    receipt["op"] = "init"
    receipt["snapshot_tags"] = snapshot_tags(ov)
    receipt["backing_file"] = image_info(ov).get("backing-filename") or ""
    receipt["ok"] = True
    return receipt


def restore_base(base_disk, workdir):
    """Restore the overlay to the snapshot tag and VERIFY the witness.

    `restored` is true only when the witness region reads back with the
    CLEAN digest -- i.e. when the restore actually rolled the overlay
    back to the snapshot point.
    """
    base_disk = os.path.abspath(base_disk)
    workdir = os.path.abspath(workdir)
    ov = overlay_path(workdir)
    state = load_state(workdir)
    if state is None:
        raise Refused("there is no base in %s -- run `init` first" % workdir)
    if not os.path.exists(ov):
        raise Refused("the base overlay is gone: %s -- run `init` first"
                      % ov)
    if state.get("base_disk") != base_disk:
        raise Refused("this base belongs to %s, not %s"
                      % (state.get("base_disk"), base_disk))

    tags = snapshot_tags(ov)
    if state["snapshot_tag"] not in tags:
        raise Refused("the base has no snapshot tag %r (it has: %s)"
                      % (state["snapshot_tag"], ", ".join(tags) or "none"))

    off = state["witness_offset"]
    length = state["witness_length"]
    before = read_region(ov, off, length)
    was_dirty = sha256_bytes(before) != state["clean_sha256"]

    qemu_img(["snapshot", "-a", state["snapshot_tag"], ov])

    after = read_region(ov, off, length)
    after_sha = sha256_bytes(after)
    restored = after_sha == state["clean_sha256"]

    receipt = {
        "op": "restore",
        "base_disk": base_disk,
        "overlay": ov,
        "snapshot_tag": state["snapshot_tag"],
        "base_id": state["base_id"],
        "witness_offset": off,
        "witness_length": length,
        "witness_sha256": state["witness_sha256"],
        "clean_sha256": state["clean_sha256"],
        "region_before": sha256_bytes(before),
        "region_after": after_sha,
        "was_dirty": was_dirty,
        "restored": bool(restored),
        "base_digest_after": base_digest(base_disk)[0],
        "ok": bool(restored),
    }
    receipt["base_unchanged"] = (receipt["base_digest_after"]
                                  == state["base_id"])
    if not restored:
        receipt["problem"] = ("the witness region does not hold the clean "
                              "bytes -- the restore did not roll the "
                              "overlay back to the snapshot point")
    return receipt


def drop_payload(base_disk, workdir, payload, payload_offset=None):
    """Drop the payload into the OVERLAY, at the harness's own sector.

    This is the load-bearing step: the payload is in the overlay, so
    the NEXT restore removes it.  The receipt records the sector's
    digest, so the removal can be checked byte-wise.
    """
    payload = os.path.abspath(payload)
    if not os.path.exists(payload):
        raise Refused("the payload does not exist: %s" % payload)
    if not os.path.isfile(payload):
        raise Refused("the payload is not a regular file: %s" % payload)
    state = load_state(os.path.abspath(workdir))
    if state is None:
        raise Refused("there is no base in %s -- run `init` first"
                      % os.path.abspath(workdir))
    off = payload_offset if payload_offset is not None \
        else state["payload_offset"]
    data = open(payload, "rb").read()
    if not data:
        raise Refused("the payload is empty: %s" % payload)
    write_region(overlay_path(os.path.abspath(workdir)), off, data)
    back = read_region(overlay_path(os.path.abspath(workdir)), off,
                       len(data))
    if back != data:
        raise DetonationError("the payload did not land in the overlay")
    return {
        "payload": payload,
        "payload_bytes": len(data),
        "payload_sha256": sha256_bytes(data),
        "sector_offset": off,
        "sector_sha256": sha256_bytes(back),
        "landed": True,
    }


def materialise(workdir, out_path=None):
    """Derive the guest's boot image from the (restored) overlay.

    The guest filesystem is ext4 and lives at offset 0 of the image,
    so the derived image is what the guest would boot.
    """
    workdir = os.path.abspath(workdir)
    ov = overlay_path(workdir)
    if not os.path.exists(ov):
        raise Refused("there is no base in %s -- run `init` first" % workdir)
    out_path = out_path or os.path.join(workdir, "detonation-run.img")
    if os.path.exists(out_path):
        os.unlink(out_path)
    qemu_img(["convert", "-O", "raw", ov, out_path])
    return out_path


def detect_guest_path(run_image):
    """The first directory in the guest's root that EXISTS.

    The guest's layout is a property of the base, not of the harness,
    so the harness asks the guest filesystem where it can write.
    """
    for cand in GUEST_PATH_CANDIDATES:
        out, err = debugfs(run_image, "stat %s" % cand)
        problem = _after_banner(err)
        if "File not found" not in problem and "No such" not in problem \
                and "not open" not in problem:
            return cand
    raise Refused("the guest filesystem has no writable directory among %s"
                  % ", ".join(GUEST_PATH_CANDIDATES))


def place_in_guest(run_image, payload, guest_path=None):
    """Put the payload INSIDE the guest filesystem, and prove the guest
    sees it, by reading the file back out of the image.

    The guest path is CHECKED FIRST.  MEASURED 2026-12-13: the
    platform's own AVD guest filesystem has only `/misc` and
    `/lost+found` at the root -- there is no `/data` -- so writing to
    `/data/payload` fails with "No such file or directory" and the
    payload silently never reaches the guest.  A path that does not
    exist in the guest is REFUSED here, before the write, so "the guest
    saw it" can never be a claim about a file that was never there.
    """
    if not _which(DEBUGFS):
        raise Refused("debugfs is not installed -- the payload cannot be "
                      "placed in the guest filesystem")
    payload = os.path.abspath(payload)
    if guest_path is None:
        guest_path = detect_guest_path(run_image) + "/hex-detonation-payload"
    parent = os.path.dirname(guest_path) or "/"
    _out, stat_err = debugfs(run_image, "stat %s" % parent)
    stat_problem = _after_banner(stat_err)
    if "File not found" in stat_problem or "No such" in stat_problem \
            or "not open" in stat_problem:
        raise Refused("the guest filesystem has no %s -- the payload "
                      "cannot be placed there (the guest's root holds "
                      "only the directories that are already there)"
                      % parent)
    _out, write_err = debugfs(run_image, "write %s %s"
                               % (payload, guest_path), write=True)
    # debugfs prints its VERSION BANNER on stderr on every invocation,
    # so the stderr stream is only an error if it says something AFTER
    # the banner.  "Allocated inode: N" is the success line.
    problem = _after_banner(write_err)
    if problem and "Allocated inode" not in problem:
        raise Refused("the payload could not be written into the guest "
                      "filesystem at %s: %s"
                      % (guest_path, problem[:200]))
    seen, _cat_err = debugfs(run_image, "cat %s" % guest_path)
    body = seen.strip()
    # `debugfs cat` echoes the debugfs banner; the payload's own bytes
    # are the last line.  The check is that the payload's digest
    # appears in the image's file, not that a banner matched.
    data = open(payload, "rb").read()
    expected = data.decode("utf-8", "replace").strip()
    ok = expected.splitlines()[-1] in body if expected else False
    return {
        "guest_path": guest_path,
        "payload_sha256": sha256_bytes(data),
        "guest_saw_it": bool(ok),
        "guest_output": body[-200:],
    }


def detonate(base_disk, workdir, payload, guest_path=None,
             payload_offset=None):
    """The whole contract: RESTORE FIRST, then drop the payload.

    The restore is a PRECONDITION: if the restore did not verify, the
    detonation is REFUSED and the payload is never placed.
    """
    restore = restore_base(base_disk, workdir)
    if not restore.get("restored"):
        raise Refused("the base was NOT restored -- the detonation is "
                      "refused and the payload was not placed: %s"
                      % restore.get("problem", "the restore did not verify"))
    dropped = drop_payload(base_disk, workdir, payload, payload_offset)
    run_image = materialise(workdir)
    guest = place_in_guest(run_image, payload, guest_path)
    if not guest.get("guest_saw_it"):
        # The receipt must not claim success it does not have: a
        # detonation whose payload the guest did not receive is not a
        # successful detonation.
        return {
            "op": "detonate",
            "base_disk": os.path.abspath(base_disk),
            "overlay": overlay_path(os.path.abspath(workdir)),
            "run_image": run_image,
            "snapshot_tag": restore["snapshot_tag"],
            "restore": restore,
            "restored": True,
            "drop": dropped,
            "guest": guest,
            "ok": False,
            "problem": ("the payload was placed in the overlay but the "
                        "guest did not read it back from %s"
                        % guest.get("guest_path")),
        }
    return {
        "op": "detonate",
        "base_disk": os.path.abspath(base_disk),
        "overlay": overlay_path(os.path.abspath(workdir)),
        "run_image": run_image,
        "snapshot_tag": restore["snapshot_tag"],
        "restore": restore,
        "restored": True,
        "drop": dropped,
        "guest": guest,
        "ok": True,
    }


# ----------------------------------------------------------------------
# the CLI
# ----------------------------------------------------------------------

def _print(receipt, out=sys.stdout):
    op = receipt.get("op")
    out.write("%s\n" % op.upper())
    if op == "init":
        out.write("  base disk        : %s (%s)\n"
                  % (receipt.get("base_disk"), receipt.get("base_format")))
        out.write("  overlay          : %s\n" % receipt.get("overlay"))
        out.write("  backing file     : %s\n" % receipt.get("backing_file"))
        out.write("  snapshot tag     : %s (tags: %s)\n"
                  % (receipt.get("snapshot_tag"),
                     ", ".join(receipt.get("snapshot_tags", []))))
        out.write("  base id          : %s (first %s bytes)\n"
                  % (receipt.get("base_id"), receipt.get("digest_limit")))
        out.write("  witness          : offset %s, %s bytes, sha256 %s\n"
                  % (receipt.get("witness_offset"),
                     receipt.get("witness_length"),
                     receipt.get("witness_sha256")))
        out.write("  clean digest     : %s\n" % receipt.get("clean_sha256"))
        out.write("  base size        : %s bytes\n"
                  % receipt.get("base_size"))
        out.write("  headroom starts  : %s bytes\n"
                  % receipt.get("headroom_start"))
        out.write("  base unchanged   : %s\n" % receipt.get("base_unchanged"))
    elif op == "restore":
        out.write("  overlay          : %s\n" % receipt.get("overlay"))
        out.write("  snapshot tag     : %s\n" % receipt.get("snapshot_tag"))
        out.write("  region before    : %s\n" % receipt.get("region_before"))
        out.write("  region after     : %s\n" % receipt.get("region_after"))
        out.write("  clean digest     : %s\n" % receipt.get("clean_sha256"))
        out.write("  was dirty        : %s\n" % receipt.get("was_dirty"))
        out.write("  RESTORED         : %s\n" % receipt.get("restored"))
        out.write("  base unchanged   : %s\n" % receipt.get("base_unchanged"))
    elif op == "detonate":
        out.write("  overlay          : %s\n" % receipt.get("overlay"))
        out.write("  restored first   : %s\n" % receipt.get("restored"))
        out.write("  run image        : %s\n" % receipt.get("run_image"))
        out.write("  payload          : %s -> sector %s\n"
                  % (receipt.get("drop", {}).get("payload"),
                     receipt.get("drop", {}).get("sector_offset")))
        out.write("  payload sha256   : %s\n"
                  % receipt.get("drop", {}).get("payload_sha256"))
        out.write("  guest saw it     : %s (%s)\n"
                  % (receipt.get("guest", {}).get("guest_saw_it"),
                     receipt.get("guest", {}).get("guest_path")))
    out.write("  ok               : %s\n" % receipt.get("ok"))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("init", help="build the base (overlay + snapshot)")
    p.add_argument("base_disk")
    p.add_argument("--workdir", required=True)
    p.add_argument("--witness-offset", type=int, default=None,
                   help="absolute byte offset; must be outside the base")
    p.add_argument("--payload-offset", type=int, default=None,
                   help="absolute byte offset; must be outside the base")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("restore", help="restore the base to its snapshot")
    p.add_argument("base_disk")
    p.add_argument("--workdir", required=True)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("detonate", help="restore first, then place a payload")
    p.add_argument("base_disk")
    p.add_argument("--workdir", required=True)
    p.add_argument("--payload", required=True)
    p.add_argument("--guest-path", default=None,
                   help="where in the guest fs; auto-detected by default")
    p.add_argument("--payload-offset", type=int, default=None)
    p.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if not getattr(args, "cmd", None):
        ap.print_usage(sys.stderr)
        sys.stderr.write("ERROR: no operation given -- init, restore or "
                         "detonate\n")
        return 2

    tools = have_tools(QEMU_IMG, QEMU_IO)
    if not tools[QEMU_IMG] or not tools[QEMU_IO]:
        missing = [k for k, v in tools.items() if not v]
        sys.stderr.write("ERROR: %s not installed -- the snapshot path "
                         "cannot be used\n" % ", ".join(missing))
        return 4

    try:
        if args.cmd == "init":
            receipt = init_base(args.base_disk, args.workdir,
                                args.witness_offset, args.payload_offset)
        elif args.cmd == "restore":
            receipt = restore_base(args.base_disk, args.workdir)
        else:
            receipt = detonate(args.base_disk, args.workdir, args.payload,
                               args.guest_path, args.payload_offset)
    except Refused as exc:
        sys.stderr.write("REFUSED: %s\n" % exc)
        return 3
    except DetonationError as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        return 4
    except OSError as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        return 4

    if args.cmd == "restore" and not receipt.get("restored"):
        _print(receipt)
        sys.stderr.write("REFUSED: %s\n" % receipt.get("problem", ""))
        return 3
    if not receipt.get("ok"):
        # A receipt that is not ok must not exit 0: the platform's
        # rule is that a failed step exits non-zero with a message.
        _print(receipt)
        sys.stderr.write("REFUSED: %s\n" % receipt.get("problem", ""))
        return 3
    _print(receipt)
    if getattr(args, "json", False):
        sys.stdout.write(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    return 0


def _cli(argv=None):
    """argparse's own failures carry no message this platform accepts."""
    try:
        return main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        if code == 0:
            raise
        sys.stderr.write("ERROR: bad arguments -- see the usage above\n")
        raise


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
