"""Feed a real attack run into the DAST ledger: engine results become observations.

`dast_scanner` books host-reported observations and never sends a request;
`attack_engine` sends requests and reports hits. This module is the join, and it
exists because the alternative - leaving the two apart - is what let the DAST
ledger claim a scan it had never run.

The join is deliberately *lossy in one direction only*:

* A **hit** becomes an observation. It carries the evidence string and the
  attack's category, which is what the ledger needs.
* A **miss** becomes nothing at all. A ledger records findings; recording
  "nothing here" would make the report read as if every page had been probed
  for every attack, which is a different and much stronger claim.

What does **not** happen here matters too: this module never decides whether a
hit is real. `attack_engine` already made that call against a specific tell, and
re-judging it in the ledger would create two sources of truth for "did this
exploit work".

Version pin: dast-join.v1
Schema pin: northstar.dast-join.v1
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Mapping, Tuple

from attack_engine import ATTACKS, AttackReport
from dast_scanner import CATEGORIES, DASTScanner

#: Module version.
DAST_JOIN_VERSION = "dast-join.v1"

#: Schema pin.
SCHEMA_PIN = "northstar.dast-join.v1"

#: The engine's categories, checked against the ledger's pinned vocabulary.
#: The ledger lacked three OWASP Top-10 items (insecure-design,
#: integrity-failure, vulnerable-component) before this batch; they are now
#: part of ``dast_scanner.CATEGORIES`` so a finding can be *named* rather than
#: coerced into a neighbouring category it does not belong to.
_KNOWN_CATEGORIES = frozenset(CATEGORIES)


class DastJoinError(Exception):
    """The engine result cannot be booked. Fail loud, never drop a finding."""


def register_attacks(scanner: DASTScanner, *, seq_start: int = 0) -> Dict[str, int]:
    """Load every engine probe as a DAST attack template.

    The loading order is fixed by ``ATTACKS`` so a replay books the same ids.
    ``seq`` is derived from the position, because the ledger requires strictly
    increasing mutation sequence numbers.
    """

    seq = seq_start
    seen: Dict[str, int] = {}
    for attack in ATTACKS:
        seq += 1
        category = attack.category
        if category not in _KNOWN_CATEGORIES:  # pragma: no cover - guarded above
            raise DastJoinError(
                f"engine category {category!r} is not expressible by the ledger"
            )
        scanner.load_attack(
            attack.attack_id,
            attack.title,
            category,
            attack.severity,
            seq,
            description=attack.path,
        )
        seen[attack.attack_id] = seq
    return seen


def book_crawl(
    scanner: DASTScanner, report: AttackReport, *, seq: int
) -> str:
    """Book the pages the engine actually probed, and return the crawl id."""

    pages = []
    seen = set()
    for attack in ATTACKS:
        url = report.origin.rstrip("/") + attack.path
        if url in seen:
            continue
        seen.add(url)
        pages.append({"url": url})
    if not pages:
        raise DastJoinError("no pages to book: the report has no probes")
    crawl = scanner.crawl(report.origin + "/", seq, tuple(pages))
    return crawl.crawl_id


def observations_for(report: AttackReport) -> Tuple[Mapping[str, Any], ...]:
    """Turn hits into observations. Misses become nothing, deliberately."""

    by_attack = {attack.attack_id: attack for attack in ATTACKS}
    rows: List[Mapping[str, Any]] = []
    for result in report.hits:
        attack = by_attack.get(result.attack_id)
        if attack is None:
            raise DastJoinError(f"hit for unknown attack {result.attack_id!r}")
        rows.append(
            {
                "page_url": report.origin.rstrip("/") + attack.path,
                "attack_id": result.attack_id,
                "evidence": result.evidence,
            }
        )
    return tuple(rows)


def scan_range(
    scanner: DASTScanner, report: AttackReport, *, seq: int
) -> Tuple[Any, Any]:
    """Book a crawl and an attack pass for one real run. Returns (crawl, scan)."""

    crawl_id = book_crawl(scanner, report, seq=seq)
    attack_report = scanner.attack(crawl_id, seq + 1, observations_for(report))
    scan_report = scanner.report(crawl_id, seq + 2)
    return crawl_id, scan_report


def join_manifest(report: AttackReport) -> Dict[str, Any]:
    """What a caller should record about the join itself."""

    hits = len(report.hits)
    misses = len(report.results) - hits
    return {
        "origin": report.origin,
        "mode": report.mode,
        "probes": len(report.results),
        "booked_observations": hits,
        "deliberately_unbooked_misses": misses,
        "engine_digest": report.digest,
        "join_digest": "sha256:"
        + hashlib.sha256(
            f"{report.origin}\x00{report.mode}\x00{hits}\x00{report.digest}".encode()
        ).hexdigest(),
        "version_pin": DAST_JOIN_VERSION,
        "schema": SCHEMA_PIN,
    }


def main() -> None:  # pragma: no cover - self-check entry point
    """Tiny self-check: a vulnerable run books ten findings; patched books none."""

    from attack_engine import run_against

    for mode, expected in (("vulnerable", 10), ("patched", 0)):
        scanner = DASTScanner()
        register_attacks(scanner, seq_start=0)
        report = run_against(mode)
        _, scan = scan_range(scanner, report, seq=100)
        assert len(scan.findings) == expected, (mode, len(scan.findings))
    print("dast join self-check OK: 10 booked on vulnerable, 0 on patched")


if __name__ == "__main__":  # pragma: no cover
    main()
