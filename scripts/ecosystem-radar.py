#!/usr/bin/env python3
"""Validate and render the Northstar ecosystem radar inventory.

The radar is a *research* artifact, not a product dependency. It exists so a
source scan can be reproduced and reviewed instead of living only in prose:
every entry pins a canonical public URL, a verification date, a maturity
claim and an absorb/defer/refuse/monitor decision. Validation is deliberately
strict; a radar that silently accepts a dead link, a duplicate or an
unverified "production" claim is worse than no radar at all.

Subcommands::

    check   validate the inventory; exit 1 on any error
    render  write a deterministic Markdown radar
    fetch   optionally refresh GitHub metadata into a cache file

The script uses only the standard library, performs no network access unless
``fetch`` is requested, and never writes outside the paths given on the
command line.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable

SCHEMA = "northstar.ecosystem-inventory.v1"
DEFAULT_INVENTORY = Path("research/ecosystem-inventory-2026-12-10.json")
DEFAULT_OUTPUT = Path("docs/research/agent-ecosystem-radar-2026-12-10.zh-CN.md")

CATEGORIES = (
    "coding-harness",
    "framework-runtime",
    "protocol",
    "security-governance",
    "sandbox-isolation",
    "memory-context",
    "evaluation",
    "community",
    "enterprise-platform",
)
KINDS = ("repo", "spec", "docs", "site", "community", "research")
STATUSES = ("active", "archived", "unknown")
MATURITIES = ("production", "preview", "experimental", "research", "unknown")
DECISIONS = ("absorb", "defer", "refuse", "monitor")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_GITHUB_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$")


class RadarError(ValueError):
    """An inventory entry or file violates the radar contract."""


def _fail(message: str) -> None:
    raise RadarError(message)


def _check_url(value: Any, *, field: str, entry_id: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{entry_id}: {field} must be a non-empty https URL")
    url = value.strip()
    if not url.startswith("https://"):
        _fail(f"{entry_id}: {field} must use https:// (got {url!r})")
    if any(ch.isspace() for ch in url):
        _fail(f"{entry_id}: {field} contains whitespace")
    rest = url[len("https://") :]
    if not rest or rest.startswith("/"):
        _fail(f"{entry_id}: {field} has no host")
    host = rest.split("/", 1)[0]
    if "@" in host:
        _fail(f"{entry_id}: {field} must not embed credentials")
    if ":" in host:
        _fail(f"{entry_id}: {field} must not embed a port")
    if "." not in host:
        _fail(f"{entry_id}: {field} host looks invalid: {host!r}")
    return url.rstrip("/")


def _check_date(value: Any, *, field: str, entry_id: str, as_of: _dt.date) -> _dt.date:
    if not isinstance(value, str) or not _DATE_RE.match(value):
        _fail(f"{entry_id}: {field} must be YYYY-MM-DD")
    try:
        parsed = _dt.date.fromisoformat(value)
    except ValueError as error:
        _fail(f"{entry_id}: {field} is not a real date: {error}")
    if parsed > as_of:
        _fail(f"{entry_id}: {field} {value} is after as_of {as_of.isoformat()}")
    return parsed


def _check_text(value: Any, *, field: str, entry_id: str, minimum: int = 1) -> str:
    if not isinstance(value, str) or len(value.strip()) < minimum:
        _fail(f"{entry_id}: {field} must be a string of at least {minimum} characters")
    return value.strip()


def _check_enum(value: Any, allowed: Iterable[str], *, field: str, entry_id: str) -> str:
    if value not in allowed:
        _fail(f"{entry_id}: {field} must be one of {', '.join(allowed)} (got {value!r})")
    return str(value)


def validate_inventory(data: Any) -> dict[str, Any]:
    """Validate one inventory object and return a normalised copy."""
    if not isinstance(data, dict):
        _fail("inventory must be a JSON object")
    if data.get("schema") != SCHEMA:
        _fail(f"inventory schema must be {SCHEMA}")
    as_of_raw = data.get("as_of")
    if not isinstance(as_of_raw, str) or not _DATE_RE.match(as_of_raw):
        _fail("inventory as_of must be YYYY-MM-DD")
    as_of = _dt.date.fromisoformat(as_of_raw)
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        _fail("inventory entries must be a non-empty list")

    seen_ids: set[str] = set()
    seen_urls: set[str] = set()
    normalised: list[dict[str, Any]] = []
    for index, raw in enumerate(entries):
        if not isinstance(raw, dict):
            _fail(f"entry #{index} must be an object")
        entry = dict(raw)
        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not _ID_RE.match(entry_id):
            _fail(f"entry #{index}: id must match {_ID_RE.pattern}")
        if entry_id in seen_ids:
            _fail(f"{entry_id}: duplicate id")
        seen_ids.add(entry_id)
        entry["name"] = _check_text(entry.get("name"), field="name", entry_id=entry_id)
        entry["category"] = _check_enum(
            entry.get("category"), CATEGORIES, field="category", entry_id=entry_id
        )
        entry["kind"] = _check_enum(entry.get("kind"), KINDS, field="kind", entry_id=entry_id)
        entry["status"] = _check_enum(
            entry.get("status"), STATUSES, field="status", entry_id=entry_id
        )
        entry["maturity"] = _check_enum(
            entry.get("maturity"), MATURITIES, field="maturity", entry_id=entry_id
        )
        entry["decision"] = _check_enum(
            entry.get("decision"), DECISIONS, field="decision", entry_id=entry_id
        )
        entry["url"] = _check_url(entry.get("url"), field="url", entry_id=entry_id)
        if entry["url"] in seen_urls:
            _fail(f"{entry_id}: duplicate canonical url {entry['url']}")
        seen_urls.add(entry["url"])
        entry["verified_at"] = _check_date(
            entry.get("verified_at"), field="verified_at", entry_id=entry_id, as_of=as_of
        ).isoformat()
        evidence = entry.get("evidence_url")
        if evidence is not None:
            entry["evidence_url"] = _check_url(
                evidence, field="evidence_url", entry_id=entry_id
            )
        if entry["maturity"] != "unknown" and not entry.get("evidence_url"):
            _fail(
                f"{entry_id}: maturity {entry['maturity']!r} needs evidence_url "
                "(an unknown maturity may omit it)"
            )
        entry["notes"] = _check_text(
            entry.get("notes"), field="notes", entry_id=entry_id, minimum=10
        )
        if entry["decision"] == "refuse" and len(entry["notes"]) < 20:
            _fail(f"{entry_id}: a refuse decision needs a substantive reason (>=20 chars)")
        public_only = entry.get("public_entry_only", False)
        if not isinstance(public_only, bool):
            _fail(f"{entry_id}: public_entry_only must be a boolean")
        if entry["kind"] == "community" and not public_only:
            _fail(
                f"{entry_id}: community entries must set public_entry_only=true; "
                "an invite page is not evidence that the group was joined or read"
            )
        entry["public_entry_only"] = public_only
        normalised.append(entry)

    # A radar with no community or protocol coverage is a project list, not an
    # ecosystem scan. Require the two categories that make the scan auditable.
    categories_present = {e["category"] for e in normalised}
    for required in ("protocol", "community"):
        if required not in categories_present:
            _fail(f"inventory needs at least one {required} entry")
    return {
        "schema": SCHEMA,
        "as_of": as_of.isoformat(),
        "entries": sorted(normalised, key=lambda e: (CATEGORIES.index(e["category"]), e["id"])),
    }


def load_inventory(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        _fail(f"inventory not found: {path}")
    except json.JSONDecodeError as error:
        _fail(f"inventory is not valid JSON: {error}")
    return validate_inventory(data)


def summarize(inventory: dict[str, Any]) -> dict[str, Any]:
    entries = inventory["entries"]
    by_category = {c: 0 for c in CATEGORIES}
    by_decision = {d: 0 for d in DECISIONS}
    by_status = {s: 0 for s in STATUSES}
    by_maturity = {m: 0 for m in MATURITIES}
    for entry in entries:
        by_category[entry["category"]] += 1
        by_decision[entry["decision"]] += 1
        by_status[entry["status"]] += 1
        by_maturity[entry["maturity"]] += 1
    return {
        "total": len(entries),
        "by_category": by_category,
        "by_decision": by_decision,
        "by_status": by_status,
        "by_maturity": by_maturity,
    }


def _escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_markdown(inventory: dict[str, Any]) -> str:
    summary = summarize(inventory)
    lines = [
        "# Northstar 生态雷达（自动渲染）",
        "",
        f"> 清单版本：`{inventory['schema']}`｜核验基准日：{inventory['as_of']}",
        "> 本页由 `scripts/ecosystem-radar.py render` 从结构化清单生成，"
        "请勿手工编辑；修改清单后重新渲染。",
        "> 条目只证明“公开入口存在且在某日被核验”，不证明项目安全、生产就绪或社区观点。",
        "",
        "## 汇总",
        "",
        f"- 条目总数：{summary['total']}",
        "- 按类别：" + "，".join(
            f"{c} {summary['by_category'][c]}" for c in CATEGORIES if summary["by_category"][c]
        ),
        "- 按裁决：" + "，".join(
            f"{d} {summary['by_decision'][d]}" for d in DECISIONS if summary["by_decision"][d]
        ),
        "- 按成熟度：" + "，".join(
            f"{m} {summary['by_maturity'][m]}" for m in MATURITIES if summary["by_maturity"][m]
        ),
        "",
    ]
    for category in CATEGORIES:
        entries = [e for e in inventory["entries"] if e["category"] == category]
        if not entries:
            continue
        lines.extend([f"## {category}", ""])
        lines.append("| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for entry in entries:
            source = f"[{entry['name']}]({entry['url']})"
            if entry.get("evidence_url"):
                source += f" / [证据]({entry['evidence_url']})"
            lines.append(
                "| {name} | {kind} | {status} | {maturity} | {decision} | {verified} | {source} | {notes} |".format(
                    name=_escape(entry["name"]),
                    kind=entry["kind"],
                    status=entry["status"],
                    maturity=entry["maturity"],
                    decision=entry["decision"],
                    verified=entry["verified_at"],
                    source=source,
                    notes=_escape(entry["notes"]),
                )
            )
        lines.append("")
    lines.extend(
        [
            "## 口径",
            "",
            "- `absorb` 表示有可复现证据支持进入产品路线；`defer` 表示排入后续里程碑；"
            "`refuse` 表示与治理边界冲突；`monitor` 表示只观察、不承诺。",
            "- `community` 条目全部标记 `public_entry_only=true`：入口公开可见，"
            "不等于已加入、读取群消息或获得维护者背书。",
            "- 成熟度 `production` 只表示项目方自述或独立资料支持其可生产使用，"
            "不是 Northstar 的兼容性或安全结论。",
            "",
        ]
    )
    return "\n".join(lines)


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, raw = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(raw, path)
    except BaseException:
        try:
            os.unlink(raw)
        except OSError:
            pass
        raise


def _github_repo(url: str) -> tuple[str, str] | None:
    match = _GITHUB_RE.match(url)
    if not match:
        return None
    return match.group(1), match.group(2)


def fetch_github_metadata(
    inventory: dict[str, Any], *, token: str | None, limit: int
) -> dict[str, Any]:
    """Refresh metadata for GitHub repository entries.

    This is an explicit, optional network step. It never treats stars or an
    ``updated_at`` timestamp as a quality claim; it only records what GitHub
    reports so the next review can spot archives and renamed projects.
    """
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "northstar-ecosystem-radar/1",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    records: list[dict[str, Any]] = []
    for entry in inventory["entries"]:
        if len(records) >= limit:
            break
        repo = _github_repo(entry["url"])
        if repo is None:
            continue
        owner, name = repo
        request = urllib.request.Request(
            f"https://api.github.com/repos/{owner}/{name}", headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            records.append(
                {"id": entry["id"], "url": entry["url"], "error": f"HTTP {error.code}"}
            )
            continue
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            records.append(
                {"id": entry["id"], "url": entry["url"], "error": type(error).__name__}
            )
            continue
        records.append(
            {
                "id": entry["id"],
                "url": entry["url"],
                "archived": bool(payload.get("archived")),
                "disabled": bool(payload.get("disabled")),
                "stars": int(payload.get("stargazers_count") or 0),
                "license": (payload.get("license") or {}).get("spdx_id"),
                "pushed_at": payload.get("pushed_at"),
                "default_branch": payload.get("default_branch"),
            }
        )
    return {
        "schema": "northstar.ecosystem-metadata.v1",
        "inventory_as_of": inventory["as_of"],
        "fetched_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
        "records": records,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("check", "render", "fetch"), help="operation to perform"
    )
    parser.add_argument(
        "--inventory",
        type=Path,
        default=DEFAULT_INVENTORY,
        help=f"inventory JSON path (default: {DEFAULT_INVENTORY})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Markdown output path for render (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--metadata",
        type=Path,
        default=Path("research/ecosystem-metadata-2026-12-10.json"),
        help="metadata cache path for fetch",
    )
    parser.add_argument(
        "--limit", type=int, default=50, help="maximum GitHub lookups for fetch (default: 50)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        inventory = load_inventory(args.inventory)
    except RadarError as error:
        print(f"radar: {error}", file=sys.stderr)
        return 1
    summary = summarize(inventory)
    if args.command == "check":
        print(
            "radar: ok "
            f"entries={summary['total']} "
            f"categories={sum(1 for n in summary['by_category'].values() if n)} "
            f"decisions={','.join(d for d in DECISIONS if summary['by_decision'][d])}"
        )
        return 0
    if args.command == "render":
        _atomic_write(args.output, render_markdown(inventory))
        print(f"radar: wrote {args.output} ({summary['total']} entries)")
        return 0
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    metadata = fetch_github_metadata(inventory, token=token, limit=max(1, args.limit))
    _atomic_write(args.metadata, json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
    failures = [r for r in metadata["records"] if "error" in r]
    print(
        f"radar: fetched {len(metadata['records'])} records, {len(failures)} errors; "
        f"wrote {args.metadata}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
