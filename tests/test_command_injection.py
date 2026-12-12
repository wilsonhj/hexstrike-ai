"""Regression tests: request data must never reach a shell, raw-exec features
are opt-in, generated scripts cannot be injected into, and the server keeps
its scratch files out of shared /tmp.

Run with: python3 -m unittest discover -s tests
"""

import ast
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# The server creates its data directory at import time: keep tests out of ~/.hexstrike.
os.environ.setdefault("HEXSTRIKE_DATA_DIR", tempfile.mkdtemp(prefix="hexstrike-test-data-"))

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(REPO_ROOT))

import test_security_hardening  # noqa: E402,F401  (installs optional-dependency stubs)
import hexstrike_server as hs  # noqa: E402

RAW_EXEC_ON = {"HEXSTRIKE_ALLOW_RAW_EXEC": "1"}
RAW_EXEC_OFF = {"HEXSTRIKE_ALLOW_RAW_EXEC": ""}


class _Marker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.marker = Path(self.tmp.name) / "pwned"

    def assertNotPwned(self):
        self.assertFalse(self.marker.exists(), "shell metacharacters were interpreted")


class TestExecutorUsesNoShell(_Marker):
    def test_metacharacters_are_literal_arguments(self):
        for payload in (f"; touch {self.marker}", f"| touch {self.marker}",
                        f"&& touch {self.marker}", f"$(touch {self.marker})",
                        f"`touch {self.marker}`", f"\ntouch {self.marker}"):
            result = hs.execute_command(f"echo safe {payload}", use_cache=False)
            self.assertNotPwned()
            self.assertIn("safe", result.get("stdout", ""), payload)

    def test_async_executor_uses_no_shell(self):
        result = hs.enhanced_process_manager._execute_command_internal(
            f"echo safe ; touch {self.marker}", {})
        self.assertNotPwned()
        self.assertIn("safe ;", result.get("stdout", ""))

    def test_unbalanced_quotes_fail_cleanly(self):
        result = hs.execute_command("echo 'unterminated", use_cache=False)
        self.assertFalse(result["success"])

    def test_missing_binary_fails_cleanly(self):
        result = hs.execute_command("definitely-not-a-real-binary-xyz", use_cache=False)
        self.assertFalse(result["success"])

    def test_stdin_and_cwd_supported_without_shell(self):
        self.assertEqual(hs.execute_command("cat", use_cache=False, stdin_data="hello\n")["stdout"], "hello\n")
        cwd = os.path.realpath(self.tmp.name)
        self.assertEqual(os.path.realpath(hs.execute_command("pwd", use_cache=False, cwd=cwd)["stdout"].strip()), cwd)

    def test_cache_distinguishes_stdin(self):
        first = hs.execute_command("cat", stdin_data="one\n")
        second = hs.execute_command("cat", stdin_data="two\n")
        self.assertEqual((first["stdout"], second["stdout"]), ("one\n", "two\n"))


class _Client(_Marker):
    def setUp(self):
        super().setUp()
        self.client = hs.app.test_client()
        patcher = mock.patch.object(hs, "API_TOKEN", "")
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, path, payload):
        return self.client.post(path, json=payload, headers={"Host": "localhost"})


class TestPipedToolsUseStdin(_Client):
    """Former `echo '{input}' | tool` endpoints now feed input on stdin."""

    def _capture(self, path, payload):
        with mock.patch.object(hs, "execute_command", return_value={"success": True}) as run:
            self.assertEqual(self.post(path, payload).status_code, 200, path)
        return run.call_args

    def test_piped_endpoints(self):
        evil = f"x' ; touch {self.marker} ; echo '"
        cases = [
            ("/api/tools/anew", {"input_data": evil}, "anew"),
            ("/api/tools/qsreplace", {"urls": evil}, "qsreplace"),
            ("/api/tools/uro", {"urls": evil}, "uro"),
            ("/api/tools/hakrawler", {"url": "https://example.com/" + evil}, "hakrawler"),
            ("/api/tools/rpcclient", {"target": "10.0.0.1", "commands": "srvinfo;" + evil}, "rpcclient"),
        ]
        for path, payload, tool in cases:
            call = self._capture(path, payload)
            command = call.args[0]
            self.assertTrue(command.startswith(tool), (path, command))
            self.assertNotIn("echo", command, path)
            self.assertIn("stdin_data", call.kwargs, path)

    def test_httpx_scan_helper_uses_stdin(self):
        with mock.patch.object(hs, "execute_command", return_value={"success": True}) as run:
            hs.execute_httpx_scan("example.com", {})
        self.assertTrue(run.call_args.args[0].startswith("httpx"))
        self.assertEqual(run.call_args.kwargs.get("stdin_data"), "example.com\n")

    def test_libc_database_uses_cwd_not_cd(self):
        with mock.patch.object(hs, "execute_command", return_value={"success": True}) as run, \
                mock.patch.object(hs, "find_libc_database_dir", return_value="/opt/libc-database"):
            self.post("/api/tools/libc-database", {"action": "find", "symbols": "puts 690"})
        self.assertTrue(run.call_args.args[0].startswith("./find"))
        self.assertEqual(run.call_args.kwargs.get("cwd"), "/opt/libc-database")


class TestRawExecIsOptIn(_Client):
    GATED = [
        ("/api/command", {"command": "echo hi"}),
        ("/api/process/execute-async", {"command": "echo hi"}),
        ("/api/python/execute", {"script": "print(1)"}),
        ("/api/python/install", {"package": "requests"}),
        ("/api/error-handling/execute-with-recovery", {"tool_name": "x", "command": "echo hi"}),
        ("/api/tools/pwntools", {"script_content": "print(1)"}),
        ("/api/tools/angr", {"binary": "/bin/ls", "script_content": "print(1)"}),
        ("/api/tools/gdb", {"binary": "/bin/ls", "commands": "shell id"}),
        ("/api/tools/gdb", {"binary": "/bin/ls", "script_file": "/tmp/x.gdb"}),
        ("/api/tools/gdb-peda", {"binary": "/bin/ls", "commands": "shell id"}),
        ("/api/tools/radare2", {"binary": "/bin/ls", "commands": "!id"}),
    ]

    def test_raw_exec_refused_by_default(self):
        with mock.patch.dict(os.environ, RAW_EXEC_OFF), \
                mock.patch.object(hs, "execute_command", side_effect=AssertionError("ran")):
            for path, payload in self.GATED:
                response = self.post(path, payload)
                self.assertEqual(response.status_code, 403, (path, payload))
                self.assertIn("HEXSTRIKE_ALLOW_RAW_EXEC", response.get_json()["error"])

    def test_raw_command_keeps_shell_when_enabled(self):
        with mock.patch.dict(os.environ, RAW_EXEC_ON):
            response = self.post("/api/command", {"command": "echo abc | tr a z", "use_cache": False})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["stdout"].strip(), "zbc")

    def test_async_shell_not_selectable_from_request_context(self):
        with mock.patch.dict(os.environ, RAW_EXEC_OFF):
            response = self.post("/api/process/execute-async",
                                 {"command": f"touch {self.marker}", "context": {"allow_shell": True}})
        self.assertEqual(response.status_code, 403)

    def test_pip_install_rejects_options_and_urls(self):
        with mock.patch.dict(os.environ, RAW_EXEC_ON), \
                mock.patch.object(hs.subprocess, "run", side_effect=AssertionError("ran pip")):
            for package in ("--index-url=https://evil.example/simple", "-r/etc/passwd",
                            "git+https://evil.example/x.git", "./local", "pkg; id"):
                self.assertEqual(self.post("/api/python/install", {"package": package}).status_code, 400, package)


class TestGeneratedScripts(_Client):
    def _generated_source(self, path, payload):
        captured = {}

        def fake_run(command, **kwargs):
            captured["src"] = Path(command.split()[1]).read_text()  # "python3 <script> ..."
            return {"success": True}

        with mock.patch.object(hs, "execute_command", side_effect=fake_run):
            response = self.post(path, payload)
        return response, captured.get("src")

    def _assert_no_injected_call(self, src):
        tree = ast.parse(src)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertNotIn("__import__", names, "request data became code")

    def test_pwntools_template_quotes_values(self):
        evil = "x' + __import__('os').system('id') + '"
        response, src = self._generated_source(
            "/api/tools/pwntools", {"target_binary": evil, "target_host": evil})
        self.assertEqual(response.status_code, 200)
        self._assert_no_injected_call(src)

    def test_pwntools_rejects_non_integer_port(self):
        response = self.post("/api/tools/pwntools",
                             {"target_host": "h", "target_port": "__import__('os').system('id')"})
        self.assertEqual(response.status_code, 400)

    def test_angr_rejects_code_in_addresses(self):
        for field in ("find_address", "avoid_addresses"):
            response = self.post("/api/tools/angr",
                                 {"binary": "/bin/ls", field: "__import__('os').system('id')"})
            self.assertEqual(response.status_code, 400, field)

    def test_angr_template_quotes_binary(self):
        response, src = self._generated_source(
            "/api/tools/angr", {"binary": "x' + __import__('os').system('id') + '", "find_address": "0x401000"})
        self.assertEqual(response.status_code, 200)
        self._assert_no_injected_call(src)

    def test_metasploit_and_pacu_reject_newlines(self):
        with mock.patch.object(hs, "execute_command", side_effect=AssertionError("ran")):
            self.assertEqual(self.post("/api/tools/metasploit", {
                "module": "auxiliary/scanner/portscan/tcp",
                "options": {"RHOSTS": "10.0.0.1\n<ruby>system('id')</ruby>"}}).status_code, 400)
            self.assertEqual(self.post("/api/tools/metasploit", {
                "module": "auxiliary/x\nirb", "options": {}}).status_code, 400)
            self.assertEqual(self.post("/api/tools/pacu", {
                "session_name": "s\nexit", "modules": "iam__enum"}).status_code, 400)


class TestArgumentInjectionGuard(_Client):
    def test_target_fields_cannot_be_options_or_multiline(self):
        with mock.patch.object(hs, "execute_command", side_effect=AssertionError("ran")), \
                mock.patch.object(hs, "execute_command_with_recovery", side_effect=AssertionError("ran")):
            for value in ("-iL/etc/passwd", "--script=x", "10.0.0.1\nid", "10.0.0.1\x00"):
                response = self.post("/api/tools/nmap", {"target": value})
                self.assertEqual(response.status_code, 400, repr(value))

    def test_normal_targets_pass(self):
        with mock.patch.object(hs, "execute_command", return_value={"success": True}), \
                mock.patch.object(hs, "execute_command_with_recovery", return_value={"success": True}):
            for value in ("10.0.0.1", "example.com", "https://example.com/a?b=-c", "10.0.0.0/24"):
                self.assertEqual(self.post("/api/tools/nmap", {"target": value}).status_code, 200, value)


class TestScratchFilesAndOutputPaths(_Client):
    def test_no_hardcoded_shared_tmp_paths(self):
        source = (REPO_ROOT / "hexstrike_server.py").read_text()
        self.assertEqual(re.findall(r"""["']/tmp/[^"']*["']""", source), [])

    def test_data_dirs_are_private(self):
        for directory in (hs.file_manager.base_dir, hs.env_manager.base_dir, hs.SCRATCH_DIR, hs.OUTPUT_ROOT):
            self.assertTrue(Path(directory).resolve().is_relative_to(Path(hs.DATA_DIR).resolve()), directory)
            self.assertEqual(stat.S_IMODE(os.stat(hs.DATA_DIR).st_mode), 0o700)

    def test_output_paths_are_contained(self):
        cases = [
            ("/api/tools/prowler", {"output_dir": "/etc/evil"}),
            ("/api/tools/scout-suite", {"report_dir": "../../evil"}),
            ("/api/tools/docker-bench-security", {"output_file": "/etc/evil.json"}),
            ("/api/tools/autorecon", {"target": "10.0.0.1", "output_dir": "/etc/evil"}),
            ("/api/tools/foremost", {"input_file": "disk.img", "output_dir": "/etc/evil"}),
            ("/api/tools/ghidra", {"binary": "/bin/ls", "project_name": "../../evil"}),
        ]
        with mock.patch.object(hs, "execute_command", side_effect=AssertionError("ran")):
            for path, payload in cases:
                self.assertEqual(self.post(path, payload).status_code, 400, path)

    def test_default_output_paths_land_in_output_root(self):
        with mock.patch.object(hs, "execute_command", return_value={"success": True}) as run:
            self.assertEqual(self.post("/api/tools/prowler", {}).status_code, 200)
        self.assertIn(str(Path(hs.OUTPUT_ROOT).resolve()), run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
