#!/usr/bin/env python3
"""G0: the rebuild-from-source branch.

WHY THIS BRANCH EXISTS (measured, round 4, DIVA):

    The official DIVA APK **404s**.  The vendor artefact no longer
    exists, so the sample cannot be analysed at all -- and a platform
    that can only intake artefacts it can download has no answer when
    the download fails.  "The vendor artefact 404s" is not a dead end;
    it is a BRANCH.

    G0 therefore has two branches:

      * the ARTEFACT branch -- the vendor's build is fetched and its
        provenance recorded;
      * the REBUILD branch -- the upstream SOURCE is fetched and built
        locally, and the platform records what it had to change to make
        it build.

    The rebuild branch is not "run gradle and hope".  It records, for
    every stage, the exact command and its real output, and it reports
    the three outcomes that matter:

      BUILT           the build produced an APK;
      BUILT-WITH-PATCH the build produced an APK, but only after a
                       patch -- and the patch is recorded, because a
                       rebuild that silently fixes the sample is a
                       different sample;
      BUILD-FAILED    the build did not produce an APK, and the failing
                       stage and its output are recorded.

    The patch record matters: DIVA's upstream `styles.xml` has a
    `<resources>>` typo that has been broken since 2016.  A rebuild
    that quietly corrected it would produce an APK that is not the
    vendor's APK, and the platform must say so rather than let the
    difference pass unnoticed.

WHAT THIS TOOL IS NOT

    It is not a general Android build system, and it does not attempt
    to resurrect gradle 2.4 / AGP 1.3.0 / jcenter() -- that toolchain
    is dead (measured).  It drives the toolchain that IS present on this
    host (aapt2 + javac + d8), and it records what it did.

USAGE

    python3 tools/rebuild_from_source.py --source <dir> \\
        [--recipe <recipe.json>] [--out <dir>] [--json]

The recipe is a JSON file describing the stages.  A recipe that does
not exist is itself a finding: the platform cannot rebuild this sample
because no recipe was recorded for it.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# Running a stage


def run_stage(cmd, cwd=None, timeout=1800, env=None):
    """Run one build stage; return a record of what happened.

    The record keeps the command and the real output, because a build
    log that has been summarised is not evidence.
    """
    e = dict(os.environ)
    if env:
        e.update(env)
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=e, shell=False)
        rc, out, err = r.returncode, r.stdout or "", r.stderr or ""
        timed_out = False
    except subprocess.TimeoutExpired as ex:
        rc = 124
        out = ex.stdout.decode("utf-8", "replace") if isinstance(ex.stdout, bytes) \
            else (ex.stdout or "")
        err = ex.stderr.decode("utf-8", "replace") if isinstance(ex.stderr, bytes) \
            else (ex.stderr or "")
        err += "\nTIMEOUT after %ss" % timeout
        timed_out = True
    except FileNotFoundError as ex:
        rc, out, err = 127, "", "NOT FOUND: %s (%s)" % (cmd[0], ex)
        timed_out = False
    return {
        "command": " ".join(cmd),
        "rc": rc,
        "stdout": out[-8000:],
        "stderr": err[-8000:],
        "seconds": round(time.time() - t0, 2),
        "timed_out": timed_out,
    }


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# The rebuild


def find_source_patch(source_dir):
    """The uncommitted patch in the source tree, if any.

    A rebuild that applies a patch produces a sample that differs from
    upstream, and that difference must be reported.  This looks for
    tracked modifications in a git tree; for a non-git tree it returns
    an empty record rather than pretending there is no difference.
    """
    if not os.path.isdir(os.path.join(source_dir, ".git")):
        return {"is_git": False, "patch": "", "files": []}
    r = subprocess.run(["git", "-C", source_dir, "diff"],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return {"is_git": True, "patch": "", "files": [], "error":
                r.stderr.strip()}
    patch = r.stdout
    files = [l.split(" b/", 1)[-1] for l in patch.split("\n")
             if l.startswith("+++ b/")]
    return {"is_git": True, "patch": patch, "files": files}


def _expand(stage, cmd, source_dir, out_dir):
    """Expand a stage's command.

    Two substitutions are supported, and neither can interpolate shell:

      {SRC} / {OUT}  -- the source tree and the output directory;
      {NAME}         -- a "repeat" entry: the glob's matches, each one
                        preceded by that entry's "prefix" list.

    The "repeat" mechanism exists because aapt2 link needs one "-R
    <file>" argument per compiled resource flat, and there are hundreds
    of them.  A glob would need a shell to turn into repeated flags,
    and a shell is exactly what a recipe must not have.
    """
    out = []
    for token in cmd:
        text = token.replace("{OUT}", out_dir).replace("{SRC}", source_dir)
        expanded = False
        # every {NAME} in the token expands to the repeat's matches
        for name, spec in (stage.get("repeat") or {}).items():
            marker = "{%s}" % name
            if marker not in text:
                continue
            import glob as _glob
            matches = sorted(_glob.glob(
                spec["glob"].replace("{OUT}", out_dir)
                .replace("{SRC}", source_dir)))
            prefix = list(spec.get("prefix", []))
            pieces = []
            for m in matches:
                pieces.extend(prefix)
                pieces.append(m)
            text = text.replace(marker, "")
            out.extend([p for p in pieces])
            expanded = True
        # A token that WAS nothing but the marker must not leave an
        # empty argument behind: an empty argv element is a file name
        # of "", and aapt2 reports that as "failed to open file: No
        # such file or directory".
        if expanded and text == "":
            continue
        out.append(text)
    return out


def rebuild(recipe, source_dir, out_dir, only=None, dry_run=False):
    """Run a recipe's stages; return a full receipt."""
    os.makedirs(out_dir, exist_ok=True)
    stages = recipe.get("stages", [])
    results = []
    for stage in stages:
        name = stage.get("name", "stage")
        if only and name not in only:
            continue
        # aapt2 compile will NOT create the directory its -o points into,
        # so every stage that writes a file gets its parent directory
        # made first.  A build that fails because a directory was
        # missing is a build failure for the wrong reason.
        for key in ("out", "dest", "output_dir"):
            if stage.get(key):
                d = stage[key].replace("{OUT}", out_dir).replace("{SRC}",
                                                                source_dir)
                d = os.path.dirname(d) or d
                os.makedirs(d, exist_ok=True)
        # A stage may name directories that must exist BEFORE it runs
        # (d8 refuses to write into a directory that is not there yet:
        # "Output must be a .zip or .jar archive or an existing
        # directory").
        for d in stage.get("mkdirs", []):
            os.makedirs(d.replace("{OUT}", out_dir).replace("{SRC}",
                                                           source_dir),
                        exist_ok=True)
        # Every path-looking argument that lands inside {OUT} gets its
        # parent directory created: aapt2 compile will not create the
        # directory its -o points into, and a build that fails because a
        # directory was missing fails for the wrong reason.
        for token in stage.get("cmd", []):
            if token.startswith("-") or "{OUT}" not in token:
                continue
            d = os.path.dirname(
                token.replace("{OUT}", out_dir).replace("{SRC}", source_dir))
            if d:
                os.makedirs(d, exist_ok=True)
        if stage.get("type") == "unzip":
            # A generic archive extraction stage: aapt2 compile emits a
            # ZIP of .flat entries, and aapt2 link wants them UNPACKED.
            cmd = [sys.executable, "-c",
                   "import sys,zipfile;"
                   "zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])",
                   stage["src"].replace("{OUT}", out_dir)
                   .replace("{SRC}", source_dir),
                   stage["dest"].replace("{OUT}", out_dir)
                   .replace("{SRC}", source_dir)]
        elif stage.get("type") == "jar":
            # A generic archive creation stage: d8 accepts a JAR of
            # class files but REJECTS a directory ("Unsupported source
            # file type"), and it also refuses a JAR that contains the
            # same class twice.
            cmd = [sys.executable, "-c",
                   "import os,sys,zipfile;"
                   "src,dst=sys.argv[1],sys.argv[2];"
                   "z=zipfile.ZipFile(dst,'w');"
                   "[z.write(os.path.join(r,f),"
                   "os.path.relpath(os.path.join(r,f),src))"
                   " for r,_,fs in os.walk(src) for f in fs "
                   "if f.endswith('.class')];"
                   "z.close()",
                   stage["src"].replace("{OUT}", out_dir)
                   .replace("{SRC}", source_dir),
                   stage["dest"].replace("{OUT}", out_dir)
                   .replace("{SRC}", source_dir)]
        else:
            cmd = _expand(stage, list(stage.get("cmd", [])), source_dir,
                          out_dir)
        if dry_run:
            results.append({"name": name, "command": " ".join(cmd),
                            "rc": 0, "stdout": "(dry run)", "stderr": "",
                            "seconds": 0.0, "timed_out": False})
            continue
        rec = run_stage(cmd, cwd=stage.get("cwd", source_dir).replace(
            "{OUT}", out_dir).replace("{SRC}", source_dir),
            timeout=stage.get("timeout", 1800))
        rec["name"] = name
        results.append(rec)
        if rec["rc"] != 0:
            break
    return results


def verify_built_apk(apk_path):
    """Check that a built artefact really is an APK with a DEX."""
    if not os.path.exists(apk_path):
        return {"exists": False, "is_apk": False, "dex_present": False,
                "entries": 0, "size": 0}
    import zipfile
    out = {"exists": True, "path": apk_path,
           "size": os.path.getsize(apk_path),
           "sha256": sha256_file(apk_path)}
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            out["entries"] = len(names)
            out["is_apk"] = "AndroidManifest.xml" in names
            dexes = [n for n in names if n.endswith(".dex")]
            out["dex_present"] = bool(dexes)
            out["dex_files"] = dexes
            out["dex_sha256"] = {}
            for d in dexes:
                out["dex_sha256"][d] = hashlib.sha256(z.read(d)).hexdigest()
            out["meta_inf"] = [n for n in names
                               if n.startswith("META-INF/")]
    except Exception as ex:
        out["is_apk"] = False
        out["error"] = str(ex)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", required=True,
                    help="the upstream source tree")
    ap.add_argument("--recipe", default=None,
                    help="the build recipe (JSON)")
    ap.add_argument("--out", default=None,
                    help="the output directory")
    ap.add_argument("--only", default=None,
                    help="comma-separated stage names to run")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    src = os.path.abspath(args.source)
    out = os.path.abspath(args.out or os.path.join(src, "hex-rebuild"))

    result = {"source": src, "out": out}

    if not os.path.isdir(src):
        result["verdict"] = "NO-SOURCE"
        result["detail"] = "the source tree %s does not exist" % src
        return _emit(result, args.json)

    if not args.recipe:
        result["verdict"] = "NO-RECIPE"
        result["detail"] = ("no build recipe was given, so the platform "
                            "cannot rebuild this sample: the vendor "
                            "artefact branch is the only branch available")
        return _emit(result, args.json)

    if not os.path.exists(args.recipe):
        result["verdict"] = "NO-RECIPE"
        result["recipe"] = args.recipe
        result["detail"] = ("the recipe %s does not exist" % args.recipe)
        return _emit(result, args.json)

    with open(args.recipe) as fh:
        recipe = json.load(fh)
    result["recipe"] = os.path.abspath(args.recipe)

    patch = find_source_patch(src)
    result["source_patch"] = {
        "is_git": patch["is_git"],
        "files": patch["files"],
        "patch": patch.get("patch", "")[:8000],
    }
    patched = bool(patch["files"])

    stages = rebuild(recipe, src, out,
                     only=set(args.only.split(",")) if args.only else None,
                     dry_run=args.dry_run)
    result["stages"] = stages

    failed = [s for s in stages if s["rc"] != 0]
    if failed:
        result["verdict"] = "BUILD-FAILED"
        result["failed_stage"] = failed[0]["name"]
        result["detail"] = ("the build failed at stage %r (rc=%d)"
                            % (failed[0]["name"], failed[0]["rc"]))
    else:
        apk = os.path.join(out, recipe.get("artifact", "app-unsigned.apk"))
        v = verify_built_apk(apk)
        result["artifact"] = v
        if not v.get("is_apk"):
            result["verdict"] = "BUILD-FAILED"
            result["detail"] = ("the build reported success but %s is not "
                                "an APK" % apk)
        elif patched:
            result["verdict"] = "BUILT-WITH-PATCH"
            result["detail"] = ("the build produced %s, but only after the "
                                "patch that modified %s -- the artefact "
                                "differs from the upstream source"
                                % (os.path.basename(apk),
                                   ", ".join(patch["files"])))
        else:
            result["verdict"] = "BUILT"
            result["detail"] = ("the build produced %s from the upstream "
                                "source with no modifications" % apk)
    return _emit(result, args.json)


def _emit(result, as_json):
    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        lines = ["# rebuild-from-source: %s" % result["source"]]
        lines.append("- verdict: %s" % result.get("verdict", "?"))
        lines.append("- detail: %s" % result.get("detail", ""))
        sp = result.get("source_patch") or {}
        if sp:
            lines.append("- source patch: %d file(s) modified%s"
                         % (len(sp.get("files", [])),
                            (": " + ", ".join(sp["files"])) if sp.get("files")
                            else ""))
        for s in result.get("stages", []):
            lines.append("- stage %s: rc=%d (%.1fs)"
                         % (s["name"], s["rc"], s["seconds"]))
            lines.append("    $ %s" % s["command"])
        art = result.get("artifact")
        if art:
            lines.append("- artefact: %s" % art.get("path", "?"))
            lines.append("- artefact size: %s" % art.get("size", 0))
            lines.append("- artefact sha256: %s" % art.get("sha256", "?"))
            lines.append("- artefact entries: %s" % art.get("entries", 0))
            lines.append("- artefact DEX files: %s"
                         % ", ".join(art.get("dex_files", [])))
        print("\n".join(lines))
    # 0 = BUILT, 1 = BUILT-WITH-PATCH, 2 = BUILD-FAILED, 3 = NO-RECIPE,
    # 4 = NO-SOURCE
    return {"BUILT": 0, "BUILT-WITH-PATCH": 1, "BUILD-FAILED": 2,
            "NO-RECIPE": 3, "NO-SOURCE": 4}.get(result.get("verdict"), 2)


if __name__ == "__main__":
    sys.exit(main())
