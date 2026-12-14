"""G0 -- the rebuild-from-source branch.

This is the regression suite for proposal P26 and the gap it closed:

    "G0 needs a rebuild-from-source branch -- a sample whose vendor
     artefact 404s cannot be analysed at all unless the platform can
     rebuild it."

The official DIVA APK 404s.  So the platform has to be able to take the
upstream SOURCE and build the sample locally, and -- this is the part
that matters -- it has to say what it had to change to make it build.

Four things are locked in here:

  * the branch produces an APK at all (BUILT / BUILT-WITH-PATCH);
  * the patch is REPORTED, not swallowed -- DIVA's upstream
    `<resources>>` typo has been broken since 2016, so a rebuild that
    quietly corrected it produces a sample that is not the vendor's
    sample, and the platform must say so;
  * the unpatched upstream FAILS, at the stage the typo breaks -- so
    "BUILT" cannot be reached by accident;
  * a sample with no recorded recipe is NO-RECIPE, not a silent
    success.

The build itself is the real one: aapt2 + javac + d8, the toolchain
that is present on this host.  The upstream gradle toolchain is dead
(measured), and a recipe that pretended otherwise would be a note, not
a capability.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, sample, tool, work

REBUILD = tool("rebuild_from_source.py")
RECIPE = tool("recipes", "diva.json")
DIVA_SRC = sample("round4", "diva", "diva-android")

# The artefacts the build needs.  A host without them cannot run this
# item, and the item must SKIP with a reason rather than silently pass.
REQUIRED = [
    "/usr/bin/aapt2",
    "/usr/lib/jvm/java-21-openjdk-arm64/bin/javac",
    "/usr/lib/jvm/java-21-openjdk-arm64/bin/java",
    os.path.join(BASE, "work", "tools", "d8.jar"),
    os.path.join(BASE, "work", "tools", "android-sdk", "android-6.0",
                 "android.jar"),
    os.path.join(BASE, "work", "tools", "diva-libs", "x", "appcompat-v7",
                 "classes.jar"),
]


def register(item):
    item("g0.rebuild.branch.builds.the.sample", "G0 rebuild branch",
         "the sample whose vendor artefact 404s is rebuilt from source",
         branch_builds)
    item("g0.rebuild.branch.reports.the.patch", "G0 rebuild branch",
         "a rebuild that needed a patch says so, and names the file",
         branch_reports_patch)
    item("g0.rebuild.branch.unpatched.source.fails", "G0 rebuild branch",
         "the unpatched upstream source FAILS to build (the control)",
         branch_unpatched_fails)
    item("g0.rebuild.branch.no.recipe.is.a.finding", "G0 rebuild branch",
         "a sample with no recorded recipe reports NO-RECIPE",
         branch_no_recipe)


def _missing():
    absent = [p for p in REQUIRED if not os.path.exists(p)]
    if not os.path.exists(REBUILD):
        absent.append(REBUILD)
    if not os.path.exists(RECIPE):
        absent.append(RECIPE)
    if not os.path.isdir(DIVA_SRC):
        absent.append(DIVA_SRC)
    return absent


def _run(source, out, extra=None):
    cmd = [sys.executable, REBUILD, "--source", source,
           "--recipe", RECIPE, "--out", out, "--json"]
    if extra:
        cmd += extra
    rc, raw = run(cmd, timeout=2400)
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = {"_unparsable": raw[-3000:], "_rc": rc}
    return rc, payload


def branch_builds():
    """The branch must produce a real APK with a real DEX."""
    absent = _missing()
    if absent:
        return False, "missing: %s" % ", ".join(absent)
    tmp = tempfile.mkdtemp(prefix="g0-rebuild-")
    try:
        rc, d = _run(DIVA_SRC, os.path.join(tmp, "out"))
        lines = ["$ python3 tools/rebuild_from_source.py --source %s "
                 "--recipe %s" % (DIVA_SRC, RECIPE),
                 "rc=%d" % rc]
        lines.append("verdict: %s" % d.get("verdict"))
        lines.append("detail: %s" % d.get("detail"))
        for s in d.get("stages", []):
            lines.append("  stage %-32s rc=%d (%.1fs)"
                         % (s["name"], s["rc"], s["seconds"]))
            if s["rc"] != 0:
                lines.append("      %s" % s["stderr"][:300])
        art = d.get("artifact") or {}
        lines.append("artefact: %s" % json.dumps(
            {k: art.get(k) for k in ("size", "entries", "is_apk",
                                     "dex_files", "sha256")}, indent=1))
        if d.get("verdict") not in ("BUILT", "BUILT-WITH-PATCH"):
            lines.append("VIOLATION: the rebuild did not produce an APK "
                         "(verdict %r)" % d.get("verdict"))
            return False, "\n".join(lines)
        if not art.get("is_apk"):
            lines.append("VIOLATION: the artefact is not an APK")
            return False, "\n".join(lines)
        if not art.get("dex_present"):
            lines.append("VIOLATION: the artefact carries no DEX")
            return False, "\n".join(lines)
        if not art.get("dex_sha256"):
            lines.append("VIOLATION: no DEX digest was recorded")
            return False, "\n".join(lines)

        # The DEX the rebuild produces must be the DEX the platform
        # already analyses.  This is what makes the rebuild branch
        # useful rather than merely possible.
        known = os.path.join(DIVA_SRC, "build-hand3", "out",
                             "app-unsigned.apk")
        if os.path.exists(known):
            import zipfile
            with zipfile.ZipFile(known) as z:
                if "classes.dex" in z.namelist():
                    import hashlib
                    want = hashlib.sha256(z.read("classes.dex")).hexdigest()
                    got = art["dex_sha256"].get("classes.dex")
                    lines.append("the known-good DEX sha256: %s" % want)
                    lines.append("the rebuilt DEX sha256:    %s" % got)
                    if want != got:
                        lines.append("VIOLATION: the rebuilt DEX differs "
                                     "from the DEX the platform analyses")
                        return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def branch_reports_patch():
    """A rebuild that needed a patch must say so, and name the file."""
    absent = _missing()
    if absent:
        return False, "missing: %s" % ", ".join(absent)
    tmp = tempfile.mkdtemp(prefix="g0-rebuild-patch-")
    try:
        rc, d = _run(DIVA_SRC, os.path.join(tmp, "out"))
        lines = ["verdict: %s" % d.get("verdict"),
                 "detail: %s" % d.get("detail")]
        sp = d.get("source_patch") or {}
        lines.append("source patch files: %s" % sp.get("files"))
        if sp.get("files"):
            lines.append("patch (first 20 lines):")
            lines.extend(sp.get("patch", "").split("\n")[:20])
        if d.get("verdict") != "BUILT-WITH-PATCH":
            lines.append("VIOLATION: the verdict is %r, not "
                         "BUILT-WITH-PATCH" % d.get("verdict"))
            lines.append("VIOLATION: the platform's DIVA tree carries an "
                         "uncommitted patch (the upstream `<resources>>` "
                         "typo), so a rebuild from it MUST be reported as "
                         "patched -- a rebuild that quietly differs from "
                         "upstream is a different sample")
            return False, "\n".join(lines)
        files = sp.get("files") or []
        if not any("styles.xml" in f for f in files):
            lines.append("VIOLATION: the patch report does not name the "
                         "styles.xml that was patched: %s" % files)
            return False, "\n".join(lines)
        if "styles.xml" not in (d.get("detail") or ""):
            lines.append("VIOLATION: the verdict's detail does not name "
                         "the patched file")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def branch_unpatched_fails():
    """THE CONTROL: the unpatched upstream source must NOT build.

    Without this, "BUILT" could be reached by accident and the patch
    report would be meaningless.
    """
    absent = _missing()
    if absent:
        return False, "missing: %s" % ", ".join(absent)
    tmp = tempfile.mkdtemp(prefix="g0-rebuild-clean-")
    try:
        clean = os.path.join(tmp, "src")
        shutil.copytree(DIVA_SRC, clean,
                        ignore=shutil.ignore_patterns("build-hand*",
                                                       "build-hand2",
                                                       "build-hand3",
                                                       "diva.apk", ".git"))
        # Restore the upstream file exactly.
        r = subprocess.run(["git", "-C", DIVA_SRC, "show",
                            "HEAD:app/src/main/res/values-v21/styles.xml"],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, ("could not read the upstream styles.xml from "
                           "git: %s" % r.stderr.strip()[:200])
        target = os.path.join(clean, "app", "src", "main", "res",
                              "values-v21", "styles.xml")
        with open(target, "w") as fh:
            fh.write(r.stdout)
        lines = ["the upstream styles.xml (first line): %r"
                 % r.stdout.split("\n")[0]]

        rc, d = _run(clean, os.path.join(tmp, "out"))
        lines.append("verdict: %s" % d.get("verdict"))
        lines.append("detail: %s" % d.get("detail"))
        for s in d.get("stages", []):
            lines.append("  stage %-32s rc=%d" % (s["name"], s["rc"]))
            if s["rc"] != 0:
                lines.append("      %s" % s["stderr"][:400])
        if d.get("verdict") != "BUILD-FAILED":
            lines.append("VIOLATION: the UNPATCHED upstream built "
                         "successfully (verdict %r) -- so the patch report "
                         "proves nothing" % d.get("verdict"))
            return False, "\n".join(lines)
        failed = [s for s in d.get("stages", []) if s["rc"] != 0]
        if not failed:
            lines.append("VIOLATION: the build failed but no stage was "
                         "recorded as failed")
            return False, "\n".join(lines)
        lines.append("failed stage: %s" % failed[0]["name"])
        if failed[0]["name"] != "resources-compile-app":
            lines.append("VIOLATION: the build failed at %r, but the "
                         "upstream `<resources>>` typo breaks the RESOURCE "
                         "COMPILE stage" % failed[0]["name"])
            return False, "\n".join(lines)
        if "styles.xml" not in failed[0]["stderr"]:
            lines.append("VIOLATION: the failure does not name styles.xml")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def branch_no_recipe():
    """A sample with no recorded recipe must report NO-RECIPE.

    "The platform cannot rebuild this sample" is a finding; a silent
    success is a lie.
    """
    if not os.path.exists(REBUILD):
        return False, "missing %s" % REBUILD
    tmp = tempfile.mkdtemp(prefix="g0-rebuild-norecipe-")
    try:
        cmd = [sys.executable, REBUILD, "--source", DIVA_SRC,
               "--out", os.path.join(tmp, "out")]
        rc, out = run(cmd, timeout=600)
        lines = ["$ python3 tools/rebuild_from_source.py --source %s "
                 "(no recipe)" % DIVA_SRC, "rc=%d" % rc]
        lines.extend(out.strip().split("\n"))
        if "NO-RECIPE" not in out:
            lines.append("VIOLATION: the tool did not report NO-RECIPE")
            return False, "\n".join(lines)
        if rc != 3:
            lines.append("VIOLATION: the exit code is %d, not 3 "
                         "(NO-RECIPE)" % rc)
            return False, "\n".join(lines)

        # A recipe that points at a file which is not there is also
        # NO-RECIPE, not a crash.
        cmd2 = [sys.executable, REBUILD, "--source", DIVA_SRC,
                "--recipe", os.path.join(tmp, "no-such-recipe.json"),
                "--out", os.path.join(tmp, "out")]
        rc2, out2 = run(cmd2, timeout=600)
        lines.append("--- a recipe that does not exist")
        lines.append("rc=%d" % rc2)
        lines.extend(out2.strip().split("\n"))
        if "NO-RECIPE" not in out2:
            lines.append("VIOLATION: a missing recipe did not report "
                         "NO-RECIPE")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
