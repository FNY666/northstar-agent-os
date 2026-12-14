"""G4 -- the CONFIG LAYER: what the sample DROPPED, and what is in it.

The config-extraction framework (`config_extract.py`) knows how to read
a configuration blob once it has the bytes.  This module is what finds
the bytes: it looks at the artefacts the dynamic run produced and runs
the framework over each one that could hold a configuration.

WHERE THE ARTEFACTS COME FROM
-----------------------------
The sandbox gives the sample four writable places:

    /tmp   /run   /var/tmp   /sample

The first three are **tmpfs**, so they vanish when the sandbox exits --
which is the point of them: the sample's scratch work is not evidence.
`/sample` is a **host bind** (the sandbox's `root/sample` directory), so
what the sample writes there SURVIVES the run and can be read.

So the collector reads `root/sample` and the run's `out/` directory, and
treats a file as a candidate only if it is a plausible size.

WHAT MAKES A FILE A CANDIDATE
-----------------------------
Two gates, and both are checked before the framework is asked:

  1. the file is not the SAMPLE ITSELF (the harness copies the sample
     into `root/sample` before running it, so the sample is always
     there);
  2. the file is between MIN_SIZE and MAX_SIZE.

The size gate matters: `extract_config` reads the WHOLE file, and the
framework's family predicates are anchored at fixed offsets.  Handing
it a 400 MB file to look for a 4-byte length prefix at offset 256 is
not an extraction, it is a denial of service against the analyst's own
machine.

THE HONESTY RULE
-----------------
The output distinguishes three cases, and they are NOT the same:

  * `extracted`  -- a parser claimed the artefact and produced fields
  * `no-config`  -- the artefact was examined and NO family claimed it
  * `not-scanned` -- the artefact was NOT examined, and why

`not-scanned` exists because "no parser claimed it" and "we never looked
at it" are different findings, and a report that merges them turns a
gap in the collection into a claim about the sample.  The size gate
puts files into `not-scanned` with the reason attached.
"""
import os

#: the smallest artefact worth looking at
MIN_SIZE = 16

#: the largest artefact worth looking at -- above this the artefact is
#: recorded, but not read into memory
MAX_SIZE = 8 * 1024 * 1024

#: how many artefacts to examine per run
MAX_ARTEFACTS = 64

#: The HARNESS's own files, which it copies into the sample's directory
#: so the sample can run them.  They are in the same directory as the
#: sample's own drops, so a collector that only looks at the directory
#: cannot tell them apart by location.
#:
#: MEASURED 2026-12-10: the first version of this collector scanned all
#: of them, and the report listed the harness's JavaScript agent, its
#: Python capture helper and its isolation probe as ARTEFACTS THE SAMPLE
#: DROPPED.  That is a false claim about the sample -- the harness put
#: them there -- and it also meant the "dropped artefacts" count was
#: wrong by three.  The names are listed here because they are the
#: harness's own constant names, not because their CONTENT is checked.
HARNESS_FILES = ("g4_agent.js", "g4_capture_inner.py", "isolation_probe.py")


def _candidate_dirs(run):
    """The host directories that can hold artefacts the sample wrote."""
    workdir = run.get("workdir")
    if not workdir:
        return []
    out = []
    for sub in ("root/sample", "out"):
        d = os.path.join(workdir, sub)
        if os.path.isdir(d):
            out.append(d)
    return out


def _sample_basename(run):
    sample = run.get("sample")
    return os.path.basename(sample) if sample else None


def collect_artefacts(run, max_artefacts=MAX_ARTEFACTS):
    """The artefacts the run produced, with the reason each was or was
    not scanned."""
    sample_name = _sample_basename(run)
    found = []
    for d in _candidate_dirs(run):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            if sample_name and name == sample_name:
                # The harness's own copy of the sample.  Scanning it
                # would report the sample's own bytes as a dropped
                # configuration -- which is true but useless, and it
                # would make the count of dropped artefacts wrong.
                continue
            if name in HARNESS_FILES:
                # The harness's own tooling, not the sample's drop.
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            found.append({
                "path": path,
                "name": name,
                "size": size,
                "scanned": MIN_SIZE <= size <= MAX_SIZE,
                "skip_reason": None if MIN_SIZE <= size <= MAX_SIZE else
                               ("too small (%d < %d)" % (size, MIN_SIZE)
                                if size < MIN_SIZE else
                                "too large (%d > %d)" % (size, MAX_SIZE)),
            })
    found.sort(key=lambda a: a["name"])
    return found[:max_artefacts]


def scan_artefacts(run, framework=None, max_artefacts=MAX_ARTEFACTS):
    """Run the config framework over the run's artefacts.

    Returns a dict:

      * `artefacts`  -- every artefact found, with its size and whether
                        it was scanned
      * `extracted`  -- the artefacts a family claimed, with their config
      * `unknown`    -- the artefacts no family claimed
      * `not_scanned`-- the artefacts that were not examined, and why
      * `channel`    -- what the channel is, and whether it could look

    The `channel` entry is the one that keeps the two kinds of absence
    apart.  If there were NO artefacts at all, the channel did not look
    and found nothing -- `channel.status` says `empty`.  If there were
    artefacts and none was claimed, the channel looked and the sample's
    artefacts hold no configuration this framework can read --
    `channel.status` says `populated`.
    """
    if framework is None:
        import config_extract
        framework = config_extract

    artefacts = collect_artefacts(run, max_artefacts=max_artefacts)
    extracted, unknown, not_scanned = [], [], []

    for art in artefacts:
        if not art["scanned"]:
            art["result"] = {"family": None, "config": {}, "parsed": False,
                             "reason": "not scanned: " + art["skip_reason"]}
            not_scanned.append(art)
            continue
        try:
            with open(art["path"], "rb") as fh:
                data = fh.read()
        except OSError as ex:
            art["result"] = {"family": None, "config": {}, "parsed": False,
                             "reason": "not scanned: %s" % ex}
            not_scanned.append(art)
            continue
        res = framework.extract_config(data)
        art["result"] = res
        if res.get("family"):
            extracted.append(art)
        else:
            unknown.append(art)

    if not artefacts:
        status = "empty"
        explanation = ("the run produced NO artefacts to scan: the sample "
                       "dropped nothing that survived the sandbox, so the "
                       "channel is EMPTY and nothing was learned -- not "
                       "that the sample has no configuration")
    else:
        status = "populated"
        explanation = ("%d artefact(s) examined; %d yielded a configuration, "
                       "%d were not claimed by any family, %d were not "
                       "scanned" % (len(artefacts), len(extracted),
                                    len(unknown), len(not_scanned)))
        if unknown:
            explanation += (" -- the unclaimed ones are 'this framework does "
                            "not know this family's format', NOT 'this "
                            "sample has no configuration'")

    return {
        "channel": {
            "instrument": "the artefacts the dynamic run dropped, read by "
                          "the config-extraction framework",
            "status": status,
            "explanation": explanation,
            "families": framework.REGISTRY.names(),
        },
        "artefacts": artefacts,
        "extracted": extracted,
        "unknown": unknown,
        "not_scanned": not_scanned,
        "counts": {
            "artefacts": len(artefacts),
            "extracted": len(extracted),
            "unknown": len(unknown),
            "not_scanned": len(not_scanned),
        },
    }
