"""Tests for scripts/ecosystem-radar.py (stdlib only)."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ecosystem-radar.py"

spec = importlib.util.spec_from_file_location("ecosystem_radar", SCRIPT)
assert spec is not None and spec.loader is not None
radar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(radar)


def entry(**overrides):
    base = {
        "id": "example",
        "name": "Example",
        "category": "coding-harness",
        "kind": "repo",
        "url": "https://github.com/example/example",
        "status": "active",
        "maturity": "experimental",
        "verified_at": "2026-12-01",
        "decision": "defer",
        "notes": "A sufficiently long note about this entry.",
        "evidence_url": "https://github.com/example/example/releases",
    }
    base.update(overrides)
    return base


def inventory(*entries):
    return {
        "schema": radar.SCHEMA,
        "as_of": "2026-12-10",
        "entries": list(entries),
    }


def valid_inventory():
    return inventory(
        entry(),
        entry(
            id="mcp",
            name="Model Context Protocol",
            category="protocol",
            kind="spec",
            url="https://modelcontextprotocol.io/specification",
            maturity="production",
            decision="absorb",
            evidence_url="https://modelcontextprotocol.io/specification/2026-07-28",
        ),
        entry(
            id="forum",
            name="LangChain Forum",
            category="community",
            kind="community",
            url="https://forum.langchain.com/",
            maturity="unknown",
            decision="monitor",
            evidence_url=None,
            public_entry_only=True,
        ),
    )


class ValidationTests(unittest.TestCase):
    def test_valid_inventory_is_sorted_by_category(self):
        data = radar.validate_inventory(valid_inventory())
        self.assertEqual(
            [e["id"] for e in data["entries"]], ["example", "mcp", "forum"]
        )

    def test_duplicate_id_rejected(self):
        data = valid_inventory()
        data["entries"].append(entry(id="example"))
        with self.assertRaisesRegex(radar.RadarError, "duplicate id"):
            radar.validate_inventory(data)

    def test_duplicate_url_rejected(self):
        data = valid_inventory()
        data["entries"].append(
            entry(id="other", url="https://github.com/example/example/")
        )
        with self.assertRaisesRegex(radar.RadarError, "duplicate canonical url"):
            radar.validate_inventory(data)

    def test_http_url_rejected(self):
        data = valid_inventory()
        data["entries"][0]["url"] = "http://example.com/"
        with self.assertRaisesRegex(radar.RadarError, "https"):
            radar.validate_inventory(data)

    def test_embedded_credentials_rejected(self):
        data = valid_inventory()
        data["entries"][0]["url"] = "https://user:pass@example.com/"
        with self.assertRaisesRegex(radar.RadarError, "credentials"):
            radar.validate_inventory(data)

    def test_verified_maturity_requires_evidence(self):
        data = valid_inventory()
        data["entries"][0]["maturity"] = "production"
        data["entries"][0]["evidence_url"] = None
        with self.assertRaisesRegex(radar.RadarError, "evidence_url"):
            radar.validate_inventory(data)

    def test_unknown_maturity_may_omit_evidence(self):
        data = valid_inventory()
        data["entries"][0]["maturity"] = "unknown"
        data["entries"][0]["evidence_url"] = None
        radar.validate_inventory(data)

    def test_future_verification_date_rejected(self):
        data = valid_inventory()
        data["entries"][0]["verified_at"] = "2027-01-01"
        with self.assertRaisesRegex(radar.RadarError, "after as_of"):
            radar.validate_inventory(data)

    def test_community_entry_requires_public_only(self):
        data = valid_inventory()
        data["entries"][2]["public_entry_only"] = False
        with self.assertRaisesRegex(radar.RadarError, "public_entry_only"):
            radar.validate_inventory(data)

    def test_refuse_needs_substantive_reason(self):
        data = valid_inventory()
        data["entries"][0]["decision"] = "refuse"
        data["entries"][0]["notes"] = "too dangerous"
        with self.assertRaisesRegex(radar.RadarError, "substantive reason"):
            radar.validate_inventory(data)

    def test_protocol_and_community_coverage_required(self):
        data = valid_inventory()
        data["entries"] = [data["entries"][0]]
        with self.assertRaisesRegex(radar.RadarError, "protocol"):
            radar.validate_inventory(data)


class RenderTests(unittest.TestCase):
    def test_render_contains_every_entry_and_summary(self):
        data = radar.validate_inventory(valid_inventory())
        text = radar.render_markdown(data)
        for name in ("Example", "Model Context Protocol", "LangChain Forum"):
            self.assertIn(name, text)
        self.assertIn("条目总数：3", text)
        self.assertIn("## coding-harness", text)
        self.assertIn("## protocol", text)
        self.assertIn("## community", text)

    def test_render_escapes_table_pipes(self):
        data = valid_inventory()
        data["entries"][0]["notes"] = "pipe | in | notes"
        text = radar.render_markdown(radar.validate_inventory(data))
        self.assertIn("pipe \\| in \\| notes", text)
        self.assertNotIn("pipe | in | notes", text)

    def test_render_is_deterministic(self):
        data = radar.validate_inventory(valid_inventory())
        self.assertEqual(radar.render_markdown(data), radar.render_markdown(copy.deepcopy(data)))


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = radar.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_check_exit_codes(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "inventory.json"
            path.write_text(json.dumps(valid_inventory()), encoding="utf-8")
            code, out, _ = self.run_cli("check", "--inventory", str(path))
            self.assertEqual(code, 0)
            self.assertIn("radar: ok entries=3", out)
            path.write_text(
                json.dumps(inventory(entry(url="http://bad.example/"))), encoding="utf-8"
            )
            code, _, err = self.run_cli("check", "--inventory", str(path))
            self.assertEqual(code, 1)
            self.assertIn("https", err)

    def test_render_writes_file(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "inventory.json"
            out_path = Path(raw) / "radar.md"
            path.write_text(json.dumps(valid_inventory()), encoding="utf-8")
            code, _, _ = self.run_cli(
                "render", "--inventory", str(path), "--output", str(out_path)
            )
            self.assertEqual(code, 0)
            self.assertIn("Northstar 生态雷达", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
