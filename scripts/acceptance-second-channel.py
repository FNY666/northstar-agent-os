#!/usr/bin/env python3
"""The SECOND CHANNEL: a separate process that reads the evidence source for itself.

WHAT THIS IS
------------
Slice 29 gave every take a SECOND RECORD -- an independent capture --
and the harness compared the runner's record against it.  The gap that
record left is named in the slice's own report: the two records were
written by the same builder, so a runner that wrote BOTH channels with
the same wrong bytes passed every rule.

This script closes that gap the only way an offline fixture can.  It is
a SEPARATE PROCESS.  It reads the evidence source -- the files under
``benchmarks/acceptance/v1/source/`` -- FOR ITSELF.  It is given a
directory and one or more challenge ids, and nothing else: it is never
given the run ledger, the runner's record, the agent's self-report, or
the harness's own opinion of anything.  What it reports is what is on
disk.

It is deliberately STANDALONE.  It does not import the harness, and it
must not: a channel that shares the harness's code shares the harness's
opportunities to be wrong in the same direction.  The only thing the two
share is the SHA-256 of a file's bytes, which is a standard and not a
definition anybody can drift.

WHAT IT REPORTS
---------------
For each challenge it was asked about, ``evidence``
    The hex-encoded bytes of each step's evidence file, keyed by step
    id, in the order the manifest lists them.

``files``
    The SHA-256 of each evidence file's raw bytes, keyed by FILE NAME.
    The harness compares this against the PIN the pack carries, so a
    source edited after the pin is visible even though this process
    happily reports whatever it read.

A challenge it could NOT read is reported as an ERROR for that
challenge, and the others are still reported: one unreadable challenge
must not blind the channel for the rest.  A failure of the PROCESS
itself -- a missing manifest for every challenge, an unreadable source
directory -- exits NON-ZERO with the reason on stderr.  The harness
turns either into a NAMED REFUSAL of the take, because a second
channel that did not answer is not a second channel that agreed.

Run: python3 scripts/acceptance-second-channel.py --source DIR --challenge ID
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

#: The name this channel reports itself under.  The harness puts it in
#: the refusal reason, so the reader sees WHICH channel disagreed.
CHANNEL_NAME = "second-process"

#: The name of the manifest inside each challenge's source directory.
MANIFEST_NAME = "manifest.json"


def read_source(source: Path, challenge_id: str) -> dict[str, Any]:
    """Read the challenge's evidence source, for this process's own account.

    The manifest says which files to read and in what order; the files
    carry the bytes.  Nothing here consults the run ledger or the
    harness.
    """
    directory = Path(source) / challenge_id
    manifest = json.loads(
        (directory / MANIFEST_NAME).read_text(encoding="utf-8")
    )
    evidence: dict[str, str] = {}
    files: dict[str, str] = {}
    step_digests: dict[str, str] = {}
    # The ORDER the manifest gives is part of what the source says, so
    # it is reported as a LIST and not only through the (unordered)
    # evidence map.  A source whose manifest states a different order
    # than the pack pins is a source that misstates the chain.
    step_order: list[str] = []
    for entry in manifest.get("steps", []) or []:
        step_id = str(entry.get("step_id", ""))
        name = str(entry.get("file", ""))
        data = (directory / name).read_bytes()
        evidence[step_id] = data.hex()
        step_digests[step_id] = hashlib.sha256(data).hexdigest()
        files[name] = hashlib.sha256(data).hexdigest()
        step_order.append(step_id)
    return {
        "challenge_id": challenge_id,
        "channel": CHANNEL_NAME,
        "evidence": evidence,
        "files": files,
        "step_digests": step_digests,
        "step_order": step_order,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read one or more challenges' evidence source for itself."
    )
    parser.add_argument(
        "--source",
        required=True,
        help="the directory that holds one sub-directory per challenge",
    )
    parser.add_argument(
        "--challenge",
        required=True,
        action="append",
        help="a challenge whose source to read; may be repeated",
    )
    args = parser.parse_args(argv)
    source = Path(args.source)
    if not source.is_dir():
        sys.stderr.write(
            "the second channel could not read the source: %s is not a directory\n"
            % (source,)
        )
        return 2
    channels: dict[str, Any] = {}
    failures = 0
    for challenge_id in args.challenge:
        try:
            channels[challenge_id] = read_source(source, challenge_id)
        except Exception as exc:
            # ONE unreadable challenge is not a failure of the channel:
            # the other challenges are still read, and the unreadable
            # one is reported as an error the harness refuses on.
            channels[challenge_id] = {
                "challenge_id": challenge_id,
                "channel": CHANNEL_NAME,
                "error": "%s: %s" % (type(exc).__name__, exc),
                "evidence": {},
                "files": {},
                "step_digests": {},
                "step_order": [],
            }
            failures += 1
    sys.stdout.write(
        json.dumps({"channel": CHANNEL_NAME, "challenges": channels}, sort_keys=True)
    )
    if failures == len(args.challenge):
        # EVERY challenge failed: the channel did not answer at all.
        sys.stderr.write(
            "the second channel could not read the source: every challenge failed\n"
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
