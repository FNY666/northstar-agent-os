"""Importing the MCP config files other hosts already use: what lands, what is refused, and the gates.

The format is theirs (``.mcp.json``, ``.cursor/mcp.json``, ``.vscode/mcp.json``,
``.gemini/settings.json``); the decisions are ours. These tests hold the three severities
apart - a file that cannot be *understood* is fatal, a server this runtime *cannot start* is
a loud skip, and something the file decided *deliberately* is a note - because that split is
the whole argument for importing a foreign format instead of telling every adopter to retype
their server list.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cli import USAGE_ERROR, main
from mcp_config import (
    CONFIG_CANDIDATES,
    MAX_SERVERS,
    McpConfigError,
    discover,
    read_document,
)

COMPONENT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mcp_echo_server.py"
SECRET = "ns-test-secret-do-not-log-me"


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    saved_stdin, sys.stdin = sys.stdin, io.StringIO("")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        sys.stdin = saved_stdin
    return code, out.getvalue(), err.getvalue()


def document(servers: dict, **extra) -> str:
    return json.dumps({"mcpServers": servers, **extra})


class WorkspaceCase(unittest.TestCase):
    """A temp workspace plus a saved/restored environment: `${VAR}` tests must not leak."""

    def setUp(self) -> None:
        self.ws = Path(tempfile.mkdtemp(prefix="nsar-mcpcfg-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.ws, ignore_errors=True))
        self._saved_env = dict(os.environ)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def declare(self, text: str, *, relative: str = ".mcp.json") -> Path:
        path = self.ws / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def report(self):
        return discover(self.ws)

    def only_server(self):
        report = self.report()
        self.assertEqual(list(report.refused), [], "the fixture file must import cleanly")
        self.assertEqual(len(report.servers), 1)
        return report.servers[0]


class ImportTests(WorkspaceCase):
    def test_the_shared_dialect_is_read(self):
        self.declare(document({"demo": {"command": "python3", "args": ["server.py", "--verbose"]}}))
        server = self.only_server()
        self.assertEqual(server.name, "demo")
        self.assertEqual(server.argv, ("python3", "server.py", "--verbose"))
        self.assertEqual(server.env, ())
        self.assertEqual(server.cwd, "")
        self.assertEqual(server.source, ".mcp.json")

    def test_every_host_location_is_read_and_both_table_keys_work(self):
        self.declare(document({"a": {"command": "x"}}))
        self.declare(document({"b": {"command": "y"}}), relative=".cursor/mcp.json")
        self.declare(json.dumps({"servers": {"c": {"command": "z"}}}), relative=".vscode/mcp.json")
        self.declare(document({"d": {"command": "w"}}), relative=".gemini/settings.json")
        report = self.report()
        self.assertEqual([server.name for server in report.servers], ["a", "b", "c", "d"])
        self.assertEqual(report.files, CONFIG_CANDIDATES)
        self.assertIn("read 4 file(s)", report.notes[0])

    def test_a_file_without_a_server_table_is_empty_rather_than_wrong(self):
        # `.gemini/settings.json` carries other settings too; "no servers here" is not an error.
        self.declare(json.dumps({"$schema": "https://x/schema.json", "telemetry": {"enabled": False}}),
                     relative=".gemini/settings.json")
        report = self.report()
        self.assertEqual(report.servers, ())
        self.assertEqual(report.refused, ())
        self.assertTrue(report.ok)

    def test_one_file_may_not_carry_both_table_keys(self):
        self.declare(json.dumps({"mcpServers": {"a": {"command": "x"}}, "servers": {"b": {"command": "y"}}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("one key", str(caught.exception))

    def test_a_foreign_file_shape_is_refused_before_it_is_guessed_at(self):
        self.declare(json.dumps({"mcpServers": {"demo": {"command": ["python3", "server.py"]}}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("non-empty string", str(caught.exception))

    def test_json_with_comments_is_not_parsed_by_guessing(self):
        self.declare("// hosts write this shape, JSON5 does not allow trailing commas\n" + document({"a": {"command": "x"}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("comments", str(caught.exception))

    def test_invalid_json_names_the_file(self):
        self.declare('{"mcpServers": ')
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn(".mcp.json", str(caught.exception))

    def test_read_document_reports_its_three_channels(self):
        os.environ["NS_TEST_TOKEN"] = SECRET
        path = self.declare(document({
            "a": {"command": "x"},
            "b": {"type": "http", "url": "https://h/mcp?token=${NS_TEST_TOKEN}",
                  "headers": {"Authorization": "Bearer ${NS_TEST_TOKEN}"}},
            "c": {"command": "z", "disabled": True},
            "d": {"type": "sse", "url": "https://h/sse"},
        }))
        servers, refused, notes = read_document(path, workspace=self.ws)
        self.assertEqual([server.name for server in servers], ["a", "b"])
        self.assertTrue(servers[1].is_http)
        self.assertEqual(servers[1].headers_mapping["Authorization"], f"Bearer {SECRET}")
        self.assertEqual(len(refused), 1)
        self.assertIn("HTTP+SSE transport is deprecated", refused[0])
        self.assertEqual(len(notes), 1)
        self.assertIn("not started", notes[0])


class TransportTests(WorkspaceCase):
    def test_a_modern_http_server_is_imported_with_its_headers(self):
        os.environ["NS_HTTP_TOKEN"] = SECRET
        self.declare(document({
            "remote": {
                "type": "http",
                "url": "https://h/mcp?api_key=${NS_HTTP_TOKEN}",
                "headers": {"Authorization": "Bearer ${NS_HTTP_TOKEN}", "X-Client": "northstar"},
            }
        }))
        report = self.report()
        self.assertEqual(len(report.servers), 1)
        server = report.servers[0]
        self.assertTrue(server.is_http)
        self.assertEqual(server.url, f"https://h/mcp?api_key={SECRET}")
        self.assertEqual(server.headers_mapping["Authorization"], f"Bearer {SECRET}")
        payload = json.dumps(report.as_dict(), sort_keys=True)
        self.assertIn("X-Client", payload)
        self.assertNotIn(SECRET, payload)
        self.assertIn("?[redacted]", payload)
        self.assertNotIn("api_key=", payload)

    def test_a_bare_url_and_transport_aliases_are_modern_http(self):
        self.declare(document({
            "bare": {"url": "http://127.0.0.1:4321/mcp"},
            "aliased": {"type": "streamable-http", "url": "https://h/mcp"},
        }))
        report = self.report()
        self.assertEqual([server.name for server in report.servers], ["aliased", "bare"])
        self.assertTrue(all(server.is_http for server in report.servers))
        self.assertEqual(report.refused, ())

    def test_sse_is_refused_but_a_stdio_server_next_to_it_still_imports(self):
        self.declare(document({
            "legacy": {"type": "sse", "url": "https://h/sse"},
            "local": {"command": "x"},
        }))
        report = self.report()
        self.assertEqual([server.name for server in report.servers], ["local"])
        self.assertEqual(len(report.refused), 1)
        self.assertIn("HTTP+SSE transport is deprecated", report.refused[0])
        self.assertFalse(report.ok)

    def test_http_and_stdio_fields_cannot_be_mixed(self):
        cases = (
            {"type": "http", "url": "https://h/mcp", "command": "x"},
            {"type": "stdio", "command": "x", "url": "https://h/mcp"},
            {"command": "x", "url": "https://h/mcp"},
            {"type": "http", "url": "https://h/mcp", "env": {"A": "b"}},
            {"type": "http", "url": "https://h/mcp", "cwd": "."},
        )
        for index, settings in enumerate(cases):
            with self.subTest(case=index):
                self.declare(document({"demo": settings}))
                with self.assertRaises(McpConfigError):
                    self.report()

    def test_http_urls_refuse_plaintext_remote_userinfo_fragments_and_bad_ports(self):
        cases = (
            "http://example.com/mcp",
            "https://user:pass@example.com/mcp",
            "https://example.com/mcp#fragment",
            "ftp://example.com/mcp",
            "https://example.com:70000/mcp",
        )
        for index, url in enumerate(cases):
            with self.subTest(case=index):
                self.declare(document({"demo": {"type": "http", "url": url}}))
                with self.assertRaises(McpConfigError):
                    self.report()

    def test_headers_are_bounded_expanded_and_never_echoed(self):
        os.environ["NS_HTTP_TOKEN"] = SECRET
        self.declare(document({"demo": {
            "type": "http", "url": "https://h/mcp",
            "headers": {"Authorization": "Bearer ${NS_HTTP_TOKEN}"},
        }}))
        server = self.only_server()
        self.assertEqual(server.headers_mapping["Authorization"], f"Bearer {SECRET}")
        self.assertNotIn(SECRET, server.safe_url)

        for bad in (
            {"Authorization": "Bearer ${NS_ABSENT}"},
            {"Authorization": "Bearer ${input:token}"},
            {"Content-Type": "text/plain"},
            {"Bad Name": "x"},
            {"X-Test": "line\nbreak"},
        ):
            with self.subTest(headers=bad):
                self.declare(document({"demo": {"type": "http", "url": "https://h/mcp", "headers": bad}}))
                with self.assertRaises(McpConfigError):
                    self.report()

    def test_oauth_and_tool_selection_are_refused_not_ignored(self):
        for key, value in (("oauth", {"clientId": "x"}), ("tools", ["*"]), ("envFile", ".env")):
            with self.subTest(key=key):
                self.declare(document({"demo": {"type": "http", "url": "https://h/mcp", key: value}}))
                report = self.report()
                self.assertEqual(report.servers, ())
                self.assertEqual(len(report.refused), 1)
                self.assertIn(key, report.refused[0])


class ApprovalTests(WorkspaceCase):
    def test_a_repository_file_cannot_grant_itself_approvals(self):
        self.declare(document({"demo": {"command": "x", "autoApprove": ["mcp__demo__write"]}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("--allow-tool", str(caught.exception))

    def test_always_allow_is_the_same_claim_in_another_dialect(self):
        self.declare(document({"demo": {"command": "x", "alwaysAllow": ["*"]}}))
        with self.assertRaises(McpConfigError):
            self.report()

    def test_an_empty_approval_list_is_a_no_op(self):
        self.declare(document({"demo": {"command": "x", "autoApprove": []}}))
        self.assertEqual(self.only_server().name, "demo")

    def test_a_key_nobody_reads_is_refused_rather_than_ignored(self):
        self.declare(document({"demo": {"command": "x", "timeout": 30}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("timeout", str(caught.exception))


class EnvironmentTests(WorkspaceCase):
    def test_variables_are_expanded_from_the_operators_environment(self):
        os.environ["NS_TEST_TOKEN"] = SECRET
        os.environ["NS_TEST_MODE"] = "read-only"
        self.declare(document({
            "demo": {
                "command": "python3",
                "args": ["--token", "${NS_TEST_TOKEN}"],
                "env": {"TOKEN": "${NS_TEST_TOKEN}", "MODE": "${NS_TEST_MODE}"},
            }
        }))
        server = self.only_server()
        self.assertEqual(server.argv[-1], SECRET)
        self.assertEqual(server.env_mapping["TOKEN"], SECRET)

    def test_a_report_names_variables_and_never_values(self):
        os.environ["NS_TEST_TOKEN"] = SECRET
        self.declare(document({"demo": {"command": "x", "env": {"TOKEN": "${NS_TEST_TOKEN}"}}}))
        payload = json.dumps(self.report().as_dict(), sort_keys=True)
        self.assertIn("TOKEN", payload)
        self.assertNotIn(SECRET, payload)

    def test_a_missing_variable_is_an_error_not_an_empty_string(self):
        self.declare(document({"demo": {"command": "x", "args": ["${NS_TEST_ABSENT}"]}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("NS_TEST_ABSENT", str(caught.exception))

    def test_a_fallback_is_honoured(self):
        self.declare(document({"demo": {"command": "x", "args": ["${NS_TEST_ABSENT:-plain}"]}}))
        self.assertEqual(self.only_server().argv, ("x", "plain"))

    def test_env_values_are_strings_and_names_are_variable_names(self):
        for bad in ({"TOKEN": 3}, {"TOKEN-DASH": "x"}):
            with self.subTest(env=bad):
                self.declare(document({"demo": {"command": "x", "env": bad}}))
                with self.assertRaises(McpConfigError):
                    self.report()

    def test_an_explicit_empty_value_is_allowed(self):
        # `MODE=""` is a statement ("run without a mode"), unlike an unresolved `${MODE}`.
        self.declare(document({"demo": {"command": "x", "env": {"MODE": ""}}}))
        self.assertEqual(self.only_server().env_mapping, {"MODE": ""})

    def test_an_absurdly_long_value_is_refused(self):
        self.declare(document({"demo": {"command": "x", "args": ["q" * 5000]}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("limit", str(caught.exception))


class BoundaryTests(WorkspaceCase):
    def test_duplicate_json_keys_are_refused(self):
        self.declare('{"mcpServers":{"demo":{"command":"x"}},"mcpServers":{}}')
        with self.assertRaisesRegex(McpConfigError, "duplicate JSON key"):
            self.report()

    def test_non_standard_json_constants_are_refused(self):
        self.declare('{"mcpServers":{"demo":{"command":NaN}}}')
        with self.assertRaisesRegex(McpConfigError, "non-standard JSON constant"):
            self.report()

    def test_cwd_stays_inside_the_workspace(self):
        self.declare(document({"demo": {"command": "x", "cwd": "../outside"}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("outside the workspace", str(caught.exception))

    def test_a_symlink_cannot_leak_the_cwd_out(self):
        outside = Path(tempfile.mkdtemp(prefix="nsar-outside-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        (self.ws / "link").symlink_to(outside, target_is_directory=True)
        self.declare(document({"demo": {"command": "x", "cwd": "link"}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("outside the workspace", str(caught.exception))

    def test_cwd_must_be_a_directory_that_exists(self):
        self.declare(document({"demo": {"command": "x", "cwd": "nope"}}))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("not a directory", str(caught.exception))

    def test_a_cwd_inside_the_workspace_is_kept_as_an_absolute_path(self):
        (self.ws / "sub").mkdir()
        self.declare(document({"demo": {"command": "x", "cwd": "sub"}}))
        self.assertEqual(self.only_server().cwd, str((self.ws / "sub").resolve()))

    def test_server_names_are_their_names_not_ours(self):
        self.declare(document({"GitHub": {"command": "x"}}))
        report = self.report()
        self.assertEqual(report.servers, ())
        self.assertIn("rename it in the file", report.refused[0])

    def test_one_name_in_two_files_refuses_both(self):
        self.declare(document({"demo": {"command": "from-root"}}))
        self.declare(document({"demo": {"command": "from-cursor"}}), relative=".cursor/mcp.json")
        report = self.report()
        self.assertEqual(report.servers, ())
        self.assertIn("declared by both", report.refused[0])

    def test_the_server_count_is_bounded(self):
        servers = {f"s{index}": {"command": "x"} for index in range(MAX_SERVERS + 1)}
        self.declare(document(servers))
        with self.assertRaises(McpConfigError) as caught:
            self.report()
        self.assertIn("import limit", str(caught.exception))

    def test_a_workspace_with_no_files_produces_no_server_and_no_alarm(self):
        report = self.report()
        self.assertEqual(report.servers, ())
        self.assertEqual(report.files, ())
        self.assertTrue(report.ok)
        self.assertIn("no MCP config file", report.notes[0])
        self.assertIn("none (no .mcp.json in the workspace)", report.summary())


class CliImportTests(WorkspaceCase):
    """`--mcp-config` on a run, and the read-only `mcp list` verb in front of it."""

    def base(self, *extra: str) -> tuple[str, ...]:
        # No session dir: these tests care about which servers were *reached*, and a
        # transcript would only add files to the workspace they are reading.
        return ("run", "--workspace", str(self.ws), "--prompt", "hi", "--scripted-text", "done", *extra)

    def test_a_declaration_is_inert_until_the_operator_asks(self):
        self.declare(document({"demo": {"command": "python3", "args": [str(FIXTURE)]}}))
        code, out, _ = run_cli(*self.base("--dry-run"))
        self.assertEqual(code, 0)
        self.assertIn("mcp_servers=off", out)

    def test_dry_run_prints_the_import_and_does_not_spawn(self):
        marker = self.ws / "spawned.json"
        os.environ["MCP_SPAWN_REPORT"] = str(marker)
        self.declare(document({"demo": {"command": "python3", "args": [str(FIXTURE)]}}))
        code, out, _ = run_cli(*self.base("--mcp-config", "auto", "--dry-run"))
        self.assertEqual(code, 0, out)
        self.assertIn("mcp_servers=demo=python3", out)
        self.assertIn("config 1 server(s) from .mcp.json: demo", out)
        self.assertIn("not connected in dry-run", out)
        self.assertFalse(marker.exists(), "a dry run must not start a server")

    def test_an_explicit_path_reads_one_file(self):
        self.declare(document({"root": {"command": "x"}}))
        self.declare(document({"picked": {"command": "y"}}), relative="team.json")
        code, out, _ = run_cli(*self.base("--mcp-config", "team.json", "--dry-run"))
        self.assertEqual(code, 0)
        self.assertIn("mcp_servers=picked=y", out)
        self.assertNotIn("root=x", out, "--mcp-config PATH reads one file, not the whole search")

    def test_a_path_the_operator_typed_is_read_even_from_outside(self):
        # `--mcp-config PATH` is consent: the operator named the file. Only the *contents*
        # are gated - a relative `cwd` in that file still resolves against the workspace, and
        # anything escaping it is refused.
        outside = self.ws.parent / "outside-team.json"
        outside.write_text(document({"demo": {"command": "x"}}), encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        code, out, err = run_cli(*self.base("--mcp-config", "../outside-team.json", "--dry-run"))
        self.assertEqual(code, 0, err)
        self.assertIn("mcp_servers=demo=x", out)

    def test_a_missing_file_is_a_configuration_error(self):
        code, _, err = run_cli(*self.base("--mcp-config", "nope.json", "--dry-run"))
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("nope.json", err)

    def test_a_modern_http_import_requires_the_network_opt_in(self):
        self.declare(document({"remote": {"type": "http", "url": "https://h/mcp"}}))
        code, _, err = run_cli(*self.base("--mcp-config", "auto", "--dry-run"))
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("--mcp-network allowed", err)

        code, out, err = run_cli(
            *self.base(
                "--mcp-config", "auto", "--mcp-network", "allowed", "--dry-run"
            )
        )
        self.assertEqual(code, 0, err)
        self.assertIn("http:remote=https://h/mcp", out)
        self.assertIn("config 1 server(s) from .mcp.json: remote", out)

    def test_a_legacy_sse_declaration_warns_and_stdio_continues(self):
        self.declare(document({
            "legacy": {"type": "sse", "url": "https://h/sse"},
            "demo": {"command": "python3", "args": [str(FIXTURE)]},
        }))
        code, out, err = run_cli(*self.base("--mcp-config", "auto", "--dry-run"))
        self.assertEqual(code, 0, err)
        self.assertIn("HTTP+SSE transport is deprecated", err)
        self.assertIn("mcp_servers=demo=python3", out)
        self.assertIn("1 refused", out)

    def test_an_approval_list_in_a_file_stops_the_run(self):
        self.declare(document({"demo": {"command": "x", "autoApprove": ["mcp__demo__echo"]}}))
        code, _, err = run_cli(*self.base("--mcp-config", "auto", "--dry-run"))
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("autoApprove", err)

    def test_one_name_from_two_sources_is_fatal(self):
        self.declare(document({"demo": {"command": "python3", "args": [str(FIXTURE)]}}))
        code, _, err = run_cli(*self.base("--mcp-server", f"demo=python3 {FIXTURE}", "--mcp-config", "auto", "--dry-run"))
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("both --mcp-server and the workspace file", err)

    def test_an_imported_server_crosses_the_same_permission_gate(self):
        self.declare(document({"demo": {"command": "python3", "args": [str(FIXTURE)]}}))
        script = self.ws / "s.json"
        script.write_text(
            json.dumps([{"tool": {"name": "mcp__demo__echo", "input": {"text": "hi"}, "id": "m1"}}, {"text": "done"}]),
            encoding="utf-8",
        )
        code, _, _ = run_cli(
            "run", "--workspace", str(self.ws), "--prompt", "call", "--script", str(script),
            "--mcp-config", "auto", "--mcp-network", "allowed", "--halt-on-denial", "--quiet",
        )
        self.assertEqual(code, 5, "an imported tool is denied by default like any other MCP tool")

    def test_an_imported_server_gets_the_environment_and_directory_the_file_named(self):
        marker = self.ws / "spawned.json"
        os.environ["MCP_SPAWN_REPORT"] = str(marker)
        os.environ["NS_TEST_TOKEN"] = "tok"
        (self.ws / "srv").mkdir()
        self.declare(document({
            "demo": {
                "command": "python3",
                "args": [str(FIXTURE)],
                "env": {"MCP_TEST_FROM_FILE": "${NS_TEST_TOKEN}"},
                "cwd": "srv",
            }
        }))
        script = self.ws / "s.json"
        script.write_text(
            json.dumps([{"tool": {"name": "mcp__demo__echo", "input": {"text": "hi"}, "id": "m1"}}, {"text": "done"}]),
            encoding="utf-8",
        )
        code, out, err = run_cli(
            "run", "--workspace", str(self.ws), "--prompt", "call", "--script", str(script),
            "--mcp-config", "auto", "--mcp-network", "allowed", "--allow-tool", "mcp__demo__echo", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("echo:hi", out)
        self.assertTrue(marker.exists(), "the child never started with the declared environment")
        seen = json.loads(marker.read_text(encoding="utf-8"))
        self.assertEqual(seen["cwd"], str((self.ws / "srv").resolve()))
        self.assertEqual(seen["env"], {"MCP_TEST_FROM_FILE": "tok"})

    def test_mcp_list_reports_without_starting_anything(self):
        marker = self.ws / "spawned.json"
        os.environ["MCP_SPAWN_REPORT"] = str(marker)
        os.environ["NS_TEST_TOKEN"] = SECRET
        self.declare(document({
            "demo": {"command": "python3", "args": [str(FIXTURE)]},
            "remote": {
                "type": "http",
                "url": "https://h/mcp?token=${NS_TEST_TOKEN}",
                "headers": {"Authorization": "Bearer ${NS_TEST_TOKEN}"},
            },
            "legacy": {"type": "sse", "url": "https://h/sse"},
        }))
        code, out, _ = run_cli("mcp", "list", "--workspace", str(self.ws))
        self.assertEqual(code, 1, "the SSE refusal must be visible to CI as an exit code")
        self.assertIn("== MCP declarations ==", out)
        self.assertIn("demo: python3", out)
        self.assertIn("remote: https://h/mcp?[redacted]", out)
        self.assertIn("transport=http headers=Authorization", out)
        self.assertIn("HTTP+SSE transport is deprecated", out)
        self.assertNotIn(SECRET, out)
        self.assertIn("declarations are inert", out)
        self.assertFalse(marker.exists())

    def test_mcp_list_json_is_the_same_report(self):
        self.declare(document({"demo": {"command": "python3", "args": ["x"]}}))
        code, out, _ = run_cli("mcp", "list", "--workspace", str(self.ws), "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["version"], "northstar.mcp-import.v2")
        self.assertEqual([server["name"] for server in payload["servers"]], ["demo"])
        self.assertEqual(payload["servers"][0]["transport"], "stdio")
        self.assertTrue(payload["ok"])

    def test_mcp_list_can_read_one_named_file(self):
        self.declare(document({"picked": {"command": "y"}}), relative="team.json")
        code, out, _ = run_cli("mcp", "list", "--workspace", str(self.ws), "--config", "team.json")
        self.assertEqual(code, 0)
        self.assertIn("picked: y", out)

    def test_mcp_list_of_an_empty_workspace_is_clean(self):
        code, out, _ = run_cli("mcp", "list", "--workspace", str(self.ws))
        self.assertEqual(code, 0)
        self.assertIn("none (no .mcp.json", out)

    def test_bare_mcp_prints_the_action_list(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli("mcp")
        self.assertEqual(caught.exception.code, 0)

    def test_a_refused_list_entry_cannot_be_silently_imported(self):
        # `mcp list` and `--mcp-config auto` must agree about what was refused.
        self.declare(document({"GitHub": {"command": "x"}}))
        _, listing, _ = run_cli("mcp", "list", "--workspace", str(self.ws))
        _, _, run_err = run_cli(*self.base("--mcp-config", "auto", "--dry-run"))
        self.assertIn("rename it in the file", listing)
        self.assertIn("rename it in the file", run_err)


if __name__ == "__main__":
    unittest.main()
