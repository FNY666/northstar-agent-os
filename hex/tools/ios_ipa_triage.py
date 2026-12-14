#!/usr/bin/env python3
"""Static triage of an IPA: metadata, Mach-O load commands, classes and strings.

Exit codes:
  0    -> exit 0   the IPA was read
  1    -> exit 1   the target could not be read as an IPA (not a zip, no
                   Payload/*.app, no Info.plist)
  2    -> exit 2   no target was given

A WRONG TARGET IS ANSWERED, NOT TRACED BACK
-------------------------------------------
MEASURED 2026-12-14 (round 18), through the platform's OWN API on a
file that exists but is not an IPA:

    job-db8e1928c8fcd0d5   state=failed  exit=1  stderr_bytes=599
    stderr.txt:
        Traceback (most recent call last):
          File "/plat/tools/ios_ipa_triage.py", line 11, in run
            with zipfile.ZipFile(ipa) as z:
        ...
        zipfile.BadZipFile: File is not a zip file

The registration accepts a FILE target and the API refuses a path that
does not exist, so the reachable wrong targets are the ones that EXIST
and are not IPAs -- and every one of them was a stack trace.  The
tool now says which one and exits 1.
"""
import argparse, os, plistlib, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path
import lief

def run(ipa, outdir=None):
    temp = tempfile.TemporaryDirectory(prefix="hex-ipa-") if outdir is None else None
    root = Path(outdir or temp.name)
    root.mkdir(parents=True, exist_ok=True)
    try:
        z = zipfile.ZipFile(ipa)
    except (zipfile.BadZipFile, OSError) as ex:
        # Not a zip at all -- MEASURED 2026-12-14 (round 18): this was
        # an uncaught `zipfile.BadZipFile` traceback.
        raise ValueError("not a zip file, so not an IPA: %s (%s)"
                         % (ipa, ex))
    with z:
        bad=z.testzip()
        if bad: raise ValueError("corrupt IPA member: "+bad)
        z.extractall(root)
    apps=list((root/'Payload').glob('*.app'))
    if not apps:
        # MEASURED 2026-12-14 (round 18): this was an uncaught
        # `ValueError: Payload/*.app not found` traceback.
        raise ValueError("no Payload/*.app in the archive, so it is not "
                         "an IPA: %s" % ipa)
    app=apps[0]
    plist = app/'Info.plist'
    if not plist.is_file():
        raise ValueError("no Info.plist in %s, so it is not an IPA: %s"
                         % (app.name, ipa))
    info=plistlib.loads(plist.read_bytes())
    ent=app/'archived-expanded-entitlements.xcent'
    binary=app/info['CFBundleExecutable']; raw=binary.read_bytes()
    obj=lief.parse(str(binary))
    bins=list(obj) if isinstance(obj,lief.MachO.FatBinary) else [obj]
    lines=[f"IPA: {ipa}",f"Bundle: {info.get('CFBundleIdentifier')}",f"MinimumOSVersion: {info.get('MinimumOSVersion')}",f"Executable: {binary.name}",f"Entitlements present: {ent.exists()}"]
    if ent.exists():
        try:
            p=subprocess.run(['plutil','-p',str(ent)],capture_output=True,text=True)
            lines.append("Entitlements: "+(p.stdout.strip().replace('\n','; ')[:1200] or p.stderr.strip()))
        except FileNotFoundError: lines.append("Entitlements: xcent present (plutil unavailable)")
    lines.append(f"Mach-O slices: {len(bins)}")
    ncmd=0; classes=set(); symbols=set()
    for i,b in enumerate(bins):
        cmds=list(b.commands); ncmd+=len(cmds)
        enc=[c for c in cmds if c.command in (lief.MachO.LoadCommand.TYPE.ENCRYPTION_INFO, lief.MachO.LoadCommand.TYPE.ENCRYPTION_INFO_64)]
        verdict='DECRYPTED (no LC_ENCRYPTION_INFO_64)' if not enc else ('ENCRYPTED' if any(getattr(c,'crypt_id',0)>0 for c in enc) else 'DECRYPTED (cryptid=0)')
        lines.append(f"Slice {i}: CPU={b.header.cpu_type}; load_commands={len(cmds)}; FairPlay={verdict}")
        for c in cmds:
            if str(c.command).find('SYMTAB')>=0: pass
        for s in getattr(b,'symbols',[]):
            name=s.name
            if name: symbols.add(name)
            m=re.search(r'\$_?OBJC_CLASS_\$_(.+)',name)
            if m: classes.add(m.group(1))
    # Objective-C metadata and stripped class names may remain in C strings.
    for m in re.finditer(rb'OBJC_CLASS_\$_([A-Za-z0-9_$]+)',raw): classes.add(m.group(1).decode('ascii','replace'))
    strings=set(x.decode('utf-8','replace') for x in re.findall(rb'[ -~]{5,}',raw))
    lines += [f"Load commands total: {ncmd}",f"Objective-C class names: {len(classes)}",f"Symbol names: {len(symbols)}",f"Printable strings (>=5 bytes): {len(strings)}"]
    needles=re.compile(r'(?i)(api[_-]?key|secret|token|password|passwd|private[_-]?key|https?://)')
    hits=[s for s in strings if needles.search(s)]
    lines.append(f"Secret/endpoint hunt hits: {len(hits)}")
    lines.extend("  "+s[:240] for s in sorted(hits)[:80])
    if temp: temp.cleanup()
    return '\n'.join(lines)

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('ipa'); ap.add_argument('-o','--output-dir'); a=ap.parse_args()
    try:
        print(run(a.ipa,a.output_dir))
    except ValueError as ex:
        # A target that is not an IPA.  MEASURED 2026-12-14 (round 18):
        # these were uncaught tracebacks in the job's stderr.
        print(str(ex))
        sys.exit(1)
