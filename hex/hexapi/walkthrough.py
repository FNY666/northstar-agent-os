"""The walkthrough item catalog.

The workbench has two walkthroughs: the seven-gate one (G0..G6, 27
checkboxes) and the red-team one (R1..R6, 19 checkboxes) -- 46 items in
total.  The API is the authority for which items exist, so the catalog
lives on the server rather than only in the page.

Each item carries:
  * item_id      -- stable key, e.g. "G0.intake.hashed"
  * gate         -- the gate it belongs to
  * title        -- what the analyst is attesting to
  * hint         -- the criterion, in the platform's own words
  * kind         -- "check" (boolean) or "text" (free answer)

The titles and hints are derived from the platform's own documented gate
criteria -- notes/case-walkthrough-g0-g3.md, the v13 roadmap's gate table,
and notes/sample-inventory-and-authorization.md.  They are NOT invented
here, and where the source documents a *failure mode* that the analyst
must actually hit, that failure mode is the hint.  The walkthrough exists
to record that a gate was actually exercised, not that it was skipped.

`GET /api/walkthrough/catalog` serves this list so a client can render the
checkboxes without hard-coding them.

PROVENANCE -- READ THIS BEFORE EDITING
--------------------------------------
The workbench page carried two checkbox lists: the seven-gate one (G0..G6)
and the red-team one (R1..R6).  That page is not on this host, so the
canonical item LISTS could not be read from it.  Rather than invent items,
every item here is derived from criteria the platform has actually
DOCUMENTED in its own notes, and `SOURCES` records which note each item
came from.

  * The G0..G6 criteria come from notes/case-walkthrough-g0-g3.md (the
    gate-by-gate walkthrough, including the failure modes each gate is
    supposed to surface), the v13 roadmap's gate table, and
    notes/sample-inventory-and-authorization.md (the G-Auth rule).
  * The R1..R6 criteria come from notes/round4-juiceshop-web-gates.md,
    which is the platform's web-track walkthrough and documents R2, R3 and
    R4 by name, plus notes/round4-badssl-tls-matrix.md for the transport
    criteria.

Consequences, stated plainly:

  * The item COUNT here is not the page's 27 + 19.  This catalog is a
    superset: it carries every criterion the notes document, and each item
    is auditable back to a source line.
  * R1, R5 and R6 are named in the platform's documents only as part of
    the range "R1-R6"; their individual subjects are not spelled out
    anywhere on this host.  The items filed under them are the web-track
    criteria that the notes DO document and that are not already covered
    by R2/R3/R4, and they say so in their own text.
  * The catalog is SERVER-AUTHORITATIVE: the page renders whatever the
    server declares, so a list that drifts from the notes is visible as a
    drift rather than being silently baked into the UI.  The fix for a
    wrong item is to correct it here, with a source.

Adding an item is additive and safe: the store keys answers by item_id, so
a new item does not disturb the answers already recorded.
"""

# kind: "check" -> answer is "" or "true"; "text" -> free-form answer.

ITEMS = [
    # ---------------------------------------------------------------- G0
    ("G0.intake.staged", "G0", "check",
     "Target is staged on disk with a recorded path",
     "The sample is on the analyst's disk and the case names its path."),
    ("G0.intake.hashed", "G0", "check",
     "SHA-256 recorded for the target",
     "sha256sum of the exact bytes analysed. A target that changes "
     "underneath the notes invalidates every gate that cites it."),
    ("G0.intake.size_mode", "G0", "check",
     "Size and mode recorded",
     "stat -c '%s bytes, mode %A'"),
    ("G0.intake.filetype", "G0", "check",
     "File type identified with file(1)",
     "`file` is a G0 filter, not a G1 tool: it does not distinguish "
     "APK from APKS/XAPK and says nothing about DEX count or native libs."),
    ("G0.auth.basis", "G0", "check",
     "Authorization basis recorded",
     "Only analyse targets you are authorized to analyse. Allowed bases: "
     "OPEN-SOURCE-RELEASE, FDROID-OFFICIAL, LOCAL-INSTALL, OWN-BUILD. "
     "Never PIRATED, PAID-NOT-OWNED, LIVE-SERVICE, LIVE-MALWARE."),
    ("G0.auth.clarity", "G0", "check",
     "Authorization is unambiguous",
     "If authorization is unclear, skip that sample and find another one."),
    ("G0.triage.facts", "G0", "text",
     "Intake notes: what the target is and why it was selected",
     "Free text. One sentence: what it is and why it was picked."),

    # ---------------------------------------------------------------- G1
    ("G1.format.identified", "G1", "check",
     "File format confirmed by a format-aware tool",
     "Not `file` alone. `file` is a G0 filter."),
    ("G1.format.tool_receipt", "G1", "check",
     "The format tool's real output is recorded",
     "The receipt is the output of the command that was actually run, not "
     "a summary written afterwards."),
    ("G1.pe.rabin2", "G1", "check",
     "PE examined with rabin2 (native)",
     "rabin2 -I for format/arch/entrypoint, rabin2 -S for sections, "
     "rabin2 -i/-E for imports/exports."),
    ("G1.pe.lief", "G1", "check",
     "PE cross-checked with LIEF",
     "LIEF 1.x: `magic` and `bits` live on optional_header, not header. "
     "In 1.x `is_dll` was dropped; test the characteristics flag list."),
    ("G1.dotnet", "G1", "check",
     ".NET assembly identified",
     "Managed PE: type and method names are readable, which is what "
     "distinguishes it from native."),
    ("G1.apk.container", "G1", "check",
     "APK container structure recorded",
     "Entry count, DEX count, native .so presence. `file` reports only "
     "'Android package (APK)'."),
    ("G1.macho", "G1", "check",
     "Mach-O / IPA structure recorded",
     "Load commands, slices, FairPlay state (cryptid), Objective-C class "
     "and symbol counts."),

    # ---------------------------------------------------------------- G2
    ("G2.container.facts", "G2", "check",
     "Container facts asserted",
     "The facts worth asserting, as counts: not as adjectives."),
    ("G2.strings.extracted", "G2", "check",
     "Strings extracted and reviewed",
     "Strings are the G2 substrate; review them, do not just count them."),
    ("G2.secrets.hunted", "G2", "check",
     "Secret hunt run over the source tree",
     "tools/secret_hunt.py. High-signal shapes only. A hunt with no hits "
     "is a valid result."),
    ("G2.sinks.found", "G2", "check",
     "Security-relevant sinks identified",
     "For a JS bundle: XSS sinks, eval, network calls, storage access, "
     "postMessage, crypto."),
    ("G2.finding.exploitable", "G2", "text",
     "The finding, with the evidence that makes it real",
     "Free text. Name the sink and the path to it, or state 'none'."),

    # ---------------------------------------------------------------- G3
    ("G3.decompiler.selected", "G3", "check",
     "Decompiler chosen and justified for the target",
     "Ghidra for native, jadx for DEX. A decompiler that only looks for "
     "function names finds nothing in a minified bundle."),
    ("G3.analysis.depth", "G3", "check",
     "Analysis depth recorded, not assumed",
     "r2 `aa` vs `aaa` vs `aaaa` differ by two orders of magnitude in "
     "functions found and wall time. Record which was used."),
    ("G3.output.reviewed", "G3", "check",
     "Decompiler output reviewed for the finding",
     "Not just produced. The point of G3 is the read."),
    ("G3.vuln.confirmed", "G3", "text",
     "The vulnerability found by decompiling, or 'none'",
     "Free text. If G3 found nothing, say so; a blank is not a finding."),

    # ---------------------------------------------------------------- G4
    ("G4.target.selected", "G4", "check",
     "Dynamic-analysis target selected and its authorization recorded",
     "Dynamic analysis needs an explicit, authorized, runnable target."),
    ("G4.environment.stated", "G4", "check",
     "Execution environment stated",
     "Device, emulator, or none. If there is no runnable path on this "
     "host, the platform must say so rather than list G4 tools with no "
     "note about the device requirement."),
    ("G4.instrumentation.applied", "G4", "check",
     "Instrumentation applied and the capture point justified",
     "A capture point derived from EXPORTS is the WRONG HOP: the export "
     "is where the call ends, the PLT stub is where it passes through."),
    ("G4.events.observed", "G4", "check",
     "Behavioural events actually observed",
     "Hooks that were called and produced values. A capture point that was "
     "never exercised is not a capture point."),
    ("G4.capture.value", "G4", "text",
     "The captured value, with its source bytes",
     "Free text. The value and where it came from, or 'no capture'."),

    # ---------------------------------------------------------------- G5
    ("G5.packed.decision", "G5", "check",
     "Is this target packed? answered by a cheap measurable check",
     "Section entropy, import count, entry-point section, packer stub "
     "presence. The gate must record 'not packed' WITH EVIDENCE instead of "
     "being silently skipped."),
    ("G5.route.selected", "G5", "check",
     "Unpacking route selected and run",
     "UPX and the PE route are validated; DEX and ELF unpacking are not "
     "built. Name the route actually used."),
    ("G5.output.validated", "G5", "check",
     "Unpacked output validated",
     "Do not report 'unpacked' without checking output validity."),
    ("G5.result", "G5", "text",
     "Unpacking result: what was recovered, or 'not packed'",
     "Free text."),

    # ---------------------------------------------------------------- G6
    ("G6.report.generated", "G6", "check",
     "Case report generated",
     "Generated from the case, not written by hand."),
    ("G6.claims.sourced", "G6", "check",
     "Every headline claim cites a job or evidence reference",
     "A job id, an artifact hash, a command receipt."),
    ("G6.tools.versioned", "G6", "check",
     "Tool versions recorded",
     "The tool and its version belong in the claim, not just the result."),
    ("G6.gaps.listed", "G6", "check",
     "Unresolved gaps and unsupported targets listed explicitly",
     "A gate with no runnable path must appear in the report as a gap, "
     "not as a pass."),
    ("G6.evidence.hashed", "G6", "text",
     "Evidence references for the report",
     "Free text. Artifact paths and hashes."),

    # ---------------------------------------------------------------- R
    # The web track.  Sources: notes/round4-juiceshop-web-gates.md and
    # notes/round4-badssl-tls-matrix.md.
    ("R1.scope.authorized", "R1", "check",
     "Target is an authorized web application and the scope is recorded",
     "Red-team work needs an explicit authorization basis and a recorded "
     "scope. The platform's own rule for samples: only analyse targets you "
     "are authorized to analyse."),
    ("R1.isolation.bound", "R1", "check",
     "The application is bound to loopback and that was VERIFIED, not assumed",
     "The app's own config may not honour a HOST variable: the platform "
     "must verify the listening socket (ss -ltnp) after startup and abort "
     "if it is not loopback -- not trust an env var."),
    ("R1.surface.enumerated", "R1", "check",
     "The route surface enumerated from the application's OWN source",
     "Read the app's route table, not the framework's route files: they "
     "export handler factories. Count the routes per prefix."),
    ("R2.injection.boundary", "R2", "check",
     "Injection tested at the API boundary, not only in the UI",
     "A query built by string concatenation is the finding. Record the "
     "actual statement and the payload that changed the row count."),
    ("R2.injection.deadends", "R2", "text",
     "The dead ends hit on the way to the exploit",
     "Free text. A tautology that changes the count and a UNION that does "
     "not are both evidence; record the dead ends."),
    ("R3.exposure.body_checked", "R3", "check",
     "Sensitive-path responses compared against the default body",
     "A 200 on a sensitive path is NOT a finding unless the response body "
     "is the sensitive content: an SPA serves its shell for any unmatched "
     "path. Compare against the app's default/root body before reporting."),
    ("R3.deliberate.exposures", "R3", "check",
     "Deliberate exposures enumerated and each confirmed by body",
     "robots.txt, metrics, admin configuration, challenge boards. For each, "
     "what the body actually contained."),
    ("R3.abuse.guard.echo", "R3", "check",
     "The application's own rate/abuse guard checked for information leak",
     "A block message that echoes the requester's address is an information "
     "disclosure in an error path."),
    ("R4.oracle.used", "R4", "check",
     "An independent oracle used to confirm the exploit reached the target",
     "The application's own counter is the control that makes this a "
     "measurement rather than a guess. A solved challenge confirms the "
     "exploit reached the database rather than a cached response."),
    ("R4.challenge.board", "R4", "text",
     "What the oracle recorded, and what remains unsolved",
     "Free text. Solved count and categories."),
    ("R5.transport.verified", "R5", "check",
     "Transport security verified against a real reference set",
     "badssl-style reference hosts give the standard answers for expired, "
     "self-signed, untrusted root, wrong hostname, revoked and incomplete "
     "chain. Compare the client's verdict against the reference."),
    ("R5.client.validation", "R5", "check",
     "Client-side certificate validation behaviour measured",
     "A finding about validation must say WHICH check was disabled or "
     "always-true, and how it was observed."),
    ("R6.scope.reported", "R6", "check",
     "Findings reported with the evidence that makes them real",
     "Each finding needs the request that produced it and the response "
     "body. A matcher that cannot tell 'found the thing' from 'found "
     "something that looks like the thing' produces a wall of false "
     "positives."),
    ("R6.negative.results", "R6", "check",
     "Negative results recorded, not just positive ones",
     "A clean application must still produce a report: 'no authorization "
     "bypass found' is a result. A platform that only looks good on "
     "vulnerable samples is not measured."),
]


def _items():
    out = []
    for item_id, gate, kind, title, hint in ITEMS:
        out.append({
            "item_id": item_id,
            "gate": gate,
            "kind": kind,
            "title": title,
            "hint": hint,
        })
    return out


CATALOG = _items()


def by_gate():
    out = {}
    for it in CATALOG:
        out.setdefault(it["gate"], []).append(it)
    return out


def gates():
    return sorted({it["gate"] for it in CATALOG},
                  key=lambda g: (g[0], int(g[1:])))


def count():
    return len(CATALOG)


def item_ids():
    return [it["item_id"] for it in CATALOG]


# ------------------------------------------------------------- provenance
#
# Which note each gate's criteria came from.  This is the audit trail for
# the catalog: an item without a source is an invention, and the module
# docstring says plainly that none of these are invented.

SOURCES = {
    "G0": ["notes/case-walkthrough-g0-g3.md#G0",
           "notes/sample-inventory-and-authorization.md (G-Auth bases)"],
    "G1": ["notes/case-walkthrough-g0-g3.md#G1"],
    "G2": ["notes/case-walkthrough-g0-g3.md#G2"],
    "G3": ["notes/case-walkthrough-g0-g3.md#G3"],
    "G4": ["notes/case-walkthrough-g0-g3.md#G4",
           "full-featured-platform-v13-roadmap.md#1 (G4 gaps)"],
    "G5": ["notes/case-walkthrough-g0-g3.md#G5"],
    "G6": ["notes/case-walkthrough-g0-g3.md#G6"],
    "R1": ["notes/round4-juiceshop-web-gates.md (web track; "
           "R1-R6 named as a range, subjects not itemised on this host)"],
    "R2": ["notes/round4-juiceshop-web-gates.md#R2"],
    "R3": ["notes/round4-juiceshop-web-gates.md#R3"],
    "R4": ["notes/round4-juiceshop-web-gates.md#R4"],
    "R5": ["notes/round4-badssl-tls-matrix.md"],
    "R6": ["notes/round4-juiceshop-web-gates.md#R3 "
           "(a finding needs the response body, not just a 200)",
           "notes/round4-notepadpp-gates.md#G2 "
           "(a clean result is recorded as a negative result, not omitted)",
           "notes/round4-uncrackable-gates.md (the negative-result case)"],
}

# Gates whose INDIVIDUAL SUBJECTS are not spelled out anywhere on this host.
# The platform's own documents name them only as part of the range "R1-R6".
# This is served with the catalog so a client can show the caveat instead of
# presenting these items as if they came from a documented R1/R5/R6 rubric.
RANGE_ONLY_GATES = ("R1", "R5", "R6")

RANGE_NOTE = (
    "R1, R5 and R6 are named in the platform's documents only as part of the "
    "range \"R1-R6\"; their individual subjects are not spelled out anywhere "
    "on this host.  The items filed under them are the web-track criteria "
    "the notes DO document and that are not already covered by R2/R3/R4."
)


def provenance():
    """The source map, served alongside the catalog."""
    out = {}
    for gate in gates():
        out[gate] = {
            "items": [it["item_id"] for it in by_gate()[gate]],
            "count": len(by_gate()[gate]),
            "sources": SOURCES.get(gate, []),
            # A gate whose individual subjects are not documented on this
            # host says so HERE, where a client can read it, rather than
            # only in a module docstring nobody sees.
            "range_only": gate in RANGE_ONLY_GATES,
        }
    return out
