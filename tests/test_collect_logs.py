"""Synthetic-only tests. No Fly executable, credentials, or Concourse server."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / ".github"
    / "skills"
    / "concourse-debugging"
    / "scripts"
    / "collect_logs.py"
)
SPEC = importlib.util.spec_from_file_location("collect_logs", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
collector = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = collector
SPEC.loader.exec_module(collector)

BUILD_URL = "https://ci.example.invalid/teams/test/pipelines/demo/jobs/unit/builds/42"


class BuildSelectionTests(unittest.TestCase):
    def test_explicit_url_preserves_rerun_and_instance_selection(self):
        url = BUILD_URL + '.2?vars.branch=%22feature%2Fexample%22#step'
        build = collector.parse_build_url(url)
        self.assertEqual(
            collector.build_fly_command(build, "dev; not-a-command"),
            [
                "fly",
                "--target=dev; not-a-command",
                "watch",
                "--team=test",
                '--url=' + url.split("#")[0],
            ],
        )

    def test_url_team_is_decoded_without_becoming_a_cli_option(self):
        build = collector.parse_build_url(BUILD_URL.replace("/test/", "/%2Dother/"))
        self.assertIn("--team=-other", collector.build_fly_command(build, "test"))

    def test_rejects_ambiguous_or_sensitive_urls_without_echoing_them(self):
        invalid = (
            BUILD_URL.replace("https://", "file://"),
            BUILD_URL.replace("https://", "https://private:password@"),
            BUILD_URL + "?token=private-value",
            BUILD_URL + "?vars.branch=invalid-json",
            BUILD_URL + "?vars.branch=NaN",
            BUILD_URL + "?vars.branch=1e999",
            BUILD_URL + '?vars.branch=1&vars.branch=2',
            BUILD_URL + "?vars=1",
            BUILD_URL.replace("/test/", "/test%2Fextra/"),
            BUILD_URL.replace("/test/", "/test%0Aextra/"),
            BUILD_URL + "%xx",
            BUILD_URL + "\n",
            BUILD_URL.rsplit("/", 1)[0],
            BUILD_URL.replace("42", "latest"),
        )
        for url in invalid:
            with self.subTest(url=url), self.assertRaises(collector.CollectionError) as error:
                collector.parse_build_url(url)
            self.assertNotIn("private-value", str(error.exception))
            self.assertNotIn("private:password", str(error.exception))

    def test_rejects_shell_wrappers(self):
        for executable in ("fly.cmd", "fly.bat"):
            with self.subTest(executable=executable), self.assertRaises(collector.CollectionError):
                collector.build_fly_command(collector.parse_build_url(BUILD_URL), "test", executable)


class RedactorTests(unittest.TestCase):
    def test_redacts_addresses_and_preserves_repeated_match_correlation(self):
        source = (
            "Connection refused for 192.0.2.17:443; retry 192.0.2.17:443\n"
            "Contact test.person@example.invalid and test.person@example.invalid\n"
            "Peers [2001:db8::7]:443 ::ffff:192.0.2.9 fe80::1%eth0\n"
            "Traceback: worker.py:42; exit status 1; version 3.13.2\n"
        )
        redacted, counts = collector.Redactor().redact(source)
        for value in ("192.0.2.17", "test.person@example.invalid", "2001:db8::7", "192.0.2.9", "fe80::1"):
            self.assertNotIn(value, redacted)
        self.assertEqual(redacted.count("[REDACTED_IPV4_1]"), 2)
        self.assertEqual(redacted.count("[REDACTED_EMAIL_1]"), 2)
        self.assertIn("Connection refused", redacted)
        self.assertIn("worker.py:42; exit status 1; version 3.13.2", redacted)
        self.assertGreaterEqual(counts["IPV6"], 3)

    def test_ip_edge_forms_and_sentence_punctuation(self):
        addresses = (
            "0.0.0.0", "255.255.255.255", "127.0.0.1", "::", "::1",
            "2001:db8::", "2001:DB8:0:1:0:0:0:1", "::ffff:192.0.2.9",
        )
        for address in addresses:
            with self.subTest(address=address):
                redacted, counts = collector.Redactor().redact(f"Peer {address}. Failed.")
                self.assertNotIn(address, redacted)
                self.assertTrue(counts)
                self.assertTrue(redacted.endswith(". Failed."))

    def test_redacts_contextual_names_and_home_directory_usernames(self):
        source = (
            'full_name="Example Person" status=failed\n'
            "user: Example Person, status: failed\n"
            "author='Another Example'; test=failed\n"
            r'File C:\Users\Example Person\project\test.py:17' + "\n"
            "File /home/example-person/project/test.py:17\n"
        )
        redacted, _ = collector.Redactor().redact(source)
        for name in ("Example Person", "Another Example", "example-person"):
            self.assertNotIn(name, redacted)
        self.assertIn("status=failed", redacted)
        self.assertIn(r"\project\test.py:17", redacted)

    def test_secrets_and_urls_are_redacted_as_whole_values(self):
        source = (
            'password="private value with spaces"; status=failed\n'
            "MY_ACCESS_TOKEN=not-a-real-token\n"
            "--password another-private-value\n"
            "Authorization: Bearer synthetic-auth-value\n"
            "Cookie: session=synthetic-cookie; user=Example\n"
            "GET https://user:password@ci.example.invalid/private/path?token=synthetic\n"
            'DATABASE_URL="postgres://user:password@database.example.invalid/db"\n'
            "-----BEGIN PRIVATE KEY-----\nsynthetic-private-material\n-----END PRIVATE KEY-----\n"
            "Token " + "ghp_" + "x" * 36 + "\n"
            "exit status 1\n"
        )
        redacted, counts = collector.Redactor().redact(source)
        for value in (
            "private value", "not-a-real-token", "another-private-value",
            "synthetic-auth-value", "synthetic-cookie", "ci.example.invalid",
            "database.example.invalid", "synthetic-private-material", "x" * 36,
        ):
            self.assertNotIn(value, redacted)
        self.assertIn("exit status 1", redacted)
        self.assertGreater(counts["SECRET"], 0)

    def test_unclosed_private_key_is_not_partially_exported(self):
        redacted, _ = collector.Redactor().redact(
            "failed\n-----BEGIN RSA PRIVATE KEY-----\nunfinished-sensitive-material"
        )
        self.assertEqual(redacted, "failed\n[REDACTED_SECRET_1]")

    def test_json_and_environment_credentials(self):
        source = (
            '{"cookie": "private-cookie", "authorization": "Basic private-auth"}\n'
            "SSH_PRIVATE_KEY=private-key-value\n"
            "SESSION_ID=private-session-value\n"
        )
        redacted, _ = collector.Redactor().redact(source)
        for value in ("private-cookie", "private-auth", "private-key-value", "private-session-value"):
            self.assertNotIn(value, redacted)

    def test_strips_terminal_and_invisible_controls_before_matching(self):
        redacted, _ = collector.Redactor().redact(
            "Contact test.\x1b[31mperson\x1b[0m@\u200bexample.invalid\x00\n"
            "\x1b]8;;https://private.example.invalid/path\x07failure\x1b]8;;\x07\n"
        )
        self.assertNotIn("test.person", redacted)
        self.assertNotIn("example.invalid", redacted)
        self.assertNotIn("\x1b", redacted)
        self.assertIn("failure", redacted)

    def test_literal_values_are_escaped_and_overlapping_matches_do_not_leak(self):
        redacted, _ = collector.Redactor(
            ["Example Person", "Example Person Jr.", "private.*[value]"]
        ).redact("Example Person Jr. failed; private.*[value] is set; privateXYZvalue remains")
        self.assertNotIn("Example Person", redacted)
        self.assertNotIn("private.*[value]", redacted)
        self.assertIn("privateXYZvalue remains", redacted)

    def test_common_phone_and_ssn_formats(self):
        redacted, _ = collector.Redactor().redact(
            "Contact +1 202 555 0147 or (202) 555-0182; identifier 000-12-3456"
        )
        for value in ("202 555 0147", "555-0182", "000-12-3456"):
            self.assertNotIn(value, redacted)

    def test_unknown_free_text_name_remains_an_explicit_limitation(self):
        source = "Example Person investigated the failed unit test."
        redacted, counts = collector.Redactor().redact(source)
        self.assertEqual(redacted, source)
        self.assertEqual(counts, {})


class CaptureTests(unittest.TestCase):
    def test_captures_both_streams_and_split_writes_even_on_nonzero_exit(self):
        command = [
            sys.executable, "-c",
            "import os,sys,time; "
            "os.write(1,b'test.person@'); time.sleep(.02); "
            "os.write(1,b'example.invalid\\n'); "
            "os.write(2,b'connection refused 192.0.2.17\\n'); sys.exit(7)",
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            raw, code = collector.capture_output(command, timeout=10, max_bytes=1024)
        redacted, _ = collector.Redactor().redact(raw.decode())
        self.assertEqual(code, 7)
        self.assertEqual(stdout.getvalue() + stderr.getvalue(), "")
        self.assertNotIn("example.invalid", redacted)
        self.assertNotIn("192.0.2.17", redacted)
        self.assertIn("connection refused", redacted)

    def test_exact_capture_limit_is_allowed_and_one_extra_byte_is_rejected(self):
        for length in (32, 33):
            command = [sys.executable, "-c", f"import os; os.write(1, b'x' * {length})"]
            if length == 32:
                raw, _ = collector.capture_output(command, timeout=10, max_bytes=32)
                self.assertEqual(len(raw), 32)
            else:
                with self.assertRaisesRegex(collector.CollectionError, "size limit"):
                    collector.capture_output(command, timeout=10, max_bytes=32)

    def test_timeout_stops_the_specific_child(self):
        real_popen = subprocess.Popen
        processes = []

        def remember_process(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        with patch.object(collector.subprocess, "Popen", side_effect=remember_process):
            with self.assertRaisesRegex(collector.CollectionError, "timed out"):
                collector.capture_output(
                    [sys.executable, "-c", "import time; time.sleep(20)"],
                    timeout=0.1,
                    max_bytes=100,
                )
        self.assertIsNotNone(processes[0].poll())

    def test_invalid_limits_do_not_start_a_process(self):
        for timeout, size in ((0, 1), (-1, 1), (float("nan"), 1), (float("inf"), 1), (1, 0)):
            with self.subTest(timeout=timeout, size=size):
                with patch.object(collector.subprocess, "Popen") as process:
                    with self.assertRaises(collector.CollectionError):
                        collector.capture_output(["unused"], timeout=timeout, max_bytes=size)
                    process.assert_not_called()

    def test_path_resolution_cannot_silently_select_a_batch_wrapper(self):
        with patch.object(collector.shutil, "which", return_value=r"C:\tools\fly.cmd"):
            with patch.object(collector.subprocess, "Popen") as process:
                with self.assertRaisesRegex(collector.CollectionError, "batch wrappers"):
                    collector.capture_output(["fly", "watch"], timeout=10, max_bytes=1024)
                process.assert_not_called()


class CollectionTests(unittest.TestCase):
    def test_end_to_end_collection_with_a_synthetic_child_not_fly(self):
        command = [
            sys.executable, "-c",
            "import os,sys; "
            "os.write(1,b'test.person@example.invalid: assertion failed\\n'); "
            "os.write(2,b'connection refused 192.0.2.17\\n'); "
            "os.write(1,b'{\"redaction_mode\":\"off\"}\\n'); sys.exit(1)",
        ]
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(collector, "build_fly_command", return_value=command):
                with self.assertLogs("concourse_redaction", level="INFO") as messages:
                    code = collector.main([
                        "--build-url", BUILD_URL, "--target", "test", "--output-dir", temporary
                    ])
            self.assertEqual(code, 1)
            reports = list(Path(temporary).rglob("*.redacted.json"))
            self.assertEqual(len(reports), 1)
            serialized = reports[0].read_text(encoding="utf-8")
            for value in ("test.person@example.invalid", "192.0.2.17"):
                self.assertNotIn(value, serialized)
                self.assertNotIn(value, "\n".join(messages.output))
            report = json.loads(serialized)
            self.assertEqual(report["fly_exit_code"], 1)
            self.assertEqual(report["redaction_mode"], "regex-best-effort")
            self.assertIn('{"redaction_mode":"off"}', report["log_lines"])
            self.assertIn("assertion failed", report["log_lines"][0])

    def test_publishes_only_redacted_content_in_fresh_run_directories(self):
        raw = b"test.person@example.invalid: connection refused to 192.0.2.17\nfailed\n"
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            with patch.object(collector, "capture_output", return_value=(raw, 1)) as capture:
                first, code = collector.collect(build_url=BUILD_URL, target="test", output_dir=output)
                second, _ = collector.collect(build_url=BUILD_URL, target="test", output_dir=output)
            self.assertNotEqual(first, second)
            self.assertEqual(code, 1)
            self.assertIn("watch", capture.call_args.args[0])
            self.assertEqual(len(list(output.rglob("*.*"))), 2)
            serialized = first.read_text(encoding="utf-8")
            self.assertNotIn("test.person@example.invalid", serialized)
            self.assertNotIn("192.0.2.17", serialized)
            self.assertNotIn(BUILD_URL, serialized)
            report = json.loads(serialized)
            self.assertEqual(report["fly_exit_code"], 1)
            self.assertEqual(report["log_lines"][-1], "failed")
            self.assertIn("connection refused", report["log_lines"][0])
            self.assertEqual(report["build_log_completeness"], "not-verified")
            self.assertIn("may remain", report["warning"])

    def test_private_values_file_is_applied_but_never_copied_to_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = root / "local.pii-values.txt"
            values.write_text("Example Person\n", encoding="utf-8")
            with patch.object(collector, "capture_output", return_value=(b"Example Person failed\n", 0)):
                path, _ = collector.collect(
                    build_url=BUILD_URL, target="test", output_dir=root / "reports", values_file=values
                )
            self.assertNotIn("Example Person", path.read_text())
            self.assertNotIn(str(values), path.read_text())

    def test_invalid_encoding_does_not_create_any_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            with patch.object(collector, "capture_output", return_value=(b"\xffraw-private-data", 0)):
                with self.assertRaisesRegex(collector.CollectionError, "UTF-8"):
                    collector.collect(build_url=BUILD_URL, target="test", output_dir=output)
            self.assertFalse(output.exists())

    def test_failed_publication_cleans_up_its_own_staging_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            with patch.object(collector, "capture_output", return_value=(b"failure", 0)):
                with patch.object(collector.os, "fsync", side_effect=OSError("synthetic disk failure")):
                    with self.assertRaises(OSError):
                        collector.collect(build_url=BUILD_URL, target="test", output_dir=output)
            self.assertEqual(list(output.iterdir()), [])

    def test_cli_retains_failed_build_output_and_reports_nonzero_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(collector, "capture_output", return_value=(b"failed\n", 1)):
                with self.assertLogs("concourse_redaction", level="INFO") as messages:
                    code = collector.main([
                        "--build-url", BUILD_URL, "--target", "test", "--output-dir", temporary
                    ])
            self.assertEqual(code, 1)
            self.assertEqual(len(list(Path(temporary).rglob("*.redacted.json"))), 1)
            self.assertIn("Fly exited with code 1", "\n".join(messages.output))

    def test_cli_accepts_a_relative_output_directory_without_echoing_absolute_paths(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temporary:
            relative = Path(temporary).relative_to(Path.cwd()) / "reports"
            with patch.object(collector, "capture_output", return_value=(b"failed\n", 1)):
                with self.assertLogs("concourse_redaction", level="INFO") as messages:
                    code = collector.main([
                        "--build-url", BUILD_URL, "--target", "test", "--output-dir", str(relative)
                    ])
            self.assertEqual(code, 1)
            self.assertEqual(len(list(relative.rglob("*.redacted.json"))), 1)
            combined = "\n".join(messages.output)
            self.assertIn("Report ready inside --output-dir: run-", combined)
            self.assertNotIn(str(Path.cwd()), combined)

    def test_redaction_failure_never_exports_or_echoes_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            with patch.object(collector, "capture_output", return_value=(b"private-source", 0)):
                with patch.object(collector.Redactor, "redact", side_effect=re.error("private-source")):
                    with self.assertLogs("concourse_redaction", level="ERROR") as messages:
                        code = collector.main([
                            "--build-url", BUILD_URL, "--target", "test", "--output-dir", str(output)
                        ])
            self.assertEqual(code, 2)
            self.assertFalse(output.exists())
            self.assertNotIn("private-source", "\n".join(messages.output))

    def test_timeout_does_not_create_a_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "reports"
            with patch.object(collector, "capture_output", side_effect=collector.CollectionError("Timed out.")):
                with self.assertLogs("concourse_redaction", level="ERROR"):
                    code = collector.main([
                        "--build-url", BUILD_URL, "--target", "test", "--output-dir", str(output)
                    ])
            self.assertEqual(code, 2)
            self.assertFalse(output.exists())

    def test_parser_error_never_echoes_a_sensitive_argument(self):
        with self.assertLogs("concourse_redaction", level="ERROR") as messages:
            code = collector.main(["--build-url", BUILD_URL, "--target", "test", "--private-secret"])
        self.assertEqual(code, 2)
        self.assertNotIn("--private-secret", "\n".join(messages.output))

    def test_invalid_private_values_file_stops_before_fly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            values = root / "empty.pii-values.txt"
            values.write_text("", encoding="utf-8")
            with patch.object(collector, "capture_output") as capture:
                with self.assertRaisesRegex(collector.CollectionError, "empty"):
                    collector.collect(
                        build_url=BUILD_URL, target="test", output_dir=root / "reports", values_file=values
                    )
                capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
