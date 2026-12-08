#!/usr/bin/env python3
"""User-run Fly collection with best-effort, local, pre-write redaction."""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit


LOGGER = logging.getLogger("concourse_redaction")
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_TIMEOUT = 120.0
MAX_VALUES_BYTES = 256 * 1024
WARNING = (
    "Regex-only redaction is best effort. Unrecognized PII, especially names, "
    "and unknown secret formats may remain. This is not a PII-free certification."
)


class CollectionError(Exception):
    """An actionable error whose message contains no captured or supplied data."""


class SafeArgumentParser(argparse.ArgumentParser):
    """Keep potentially sensitive argument values out of parser diagnostics."""

    def error(self, message: str) -> None:
        raise CollectionError(
            "Invalid command arguments. Run collect_logs.py --help for the "
            "required options; argument values are intentionally not echoed."
        )


@dataclass(frozen=True)
class Build:
    """A validated job-build URL and its decoded team."""

    url: str
    team: str


@dataclass(frozen=True)
class Span:
    """A source interval to replace before any log content is written."""

    start: int
    end: int
    kind: str


def _has_controls(value: str) -> bool:
    return any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)


def parse_build_url(value: str) -> Build:
    """Accept an explicit job-build URL, including reruns and instance vars."""
    error = (
        "Invalid build URL. Use an http(s) URL with "
        "/teams/TEAM/pipelines/PIPELINE/jobs/JOB/builds/NUMBER, without credentials "
        "or control characters. Only vars and vars.* query parameters are supported."
    )
    if value != value.strip() or _has_controls(value):
        raise CollectionError(error)
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise CollectionError(error)
    try:
        parsed = urlsplit(value)
        port = parsed.port
        decoded = unquote(value, errors="strict")
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or port == 0
            or _has_controls(decoded)
            or "\\" in parsed.netloc
        ):
            raise CollectionError(error)
        parts = parsed.path.rstrip("/").split("/")
        if (
            len(parts) != 9
            or parts[0] != ""
            or parts[1::2] != ["teams", "pipelines", "jobs", "builds"]
        ):
            raise CollectionError(error)
        team, pipeline, job, build = (
            unquote(part, errors="strict") for part in parts[2::2]
        )
        if any(not part or "/" in part or "\\" in part for part in (team, pipeline, job)):
            raise CollectionError(error)
        if not re.fullmatch(r"[1-9][0-9]*(?:\.[1-9][0-9]*)?", build):
            raise CollectionError(error)
        seen: set[str] = set()
        for key, raw_value in parse_qsl(
            parsed.query, keep_blank_values=True, strict_parsing=True, errors="strict"
        ):
            if (
                (key != "vars" and not (key.startswith("vars.") and len(key) > 5))
                or key in seen
            ):
                raise CollectionError(error)
            instance_value = json.loads(raw_value)
            json.dumps(instance_value, allow_nan=False)
            if key == "vars" and not isinstance(instance_value, dict):
                raise CollectionError(error)
            seen.add(key)
    except (ValueError, UnicodeError):
        raise CollectionError(error) from None
    return Build(parsed._replace(path=parsed.path.rstrip("/"), fragment="").geturl(), team)


def build_fly_command(build: Build, target: str, fly: str = "fly") -> list[str]:
    """Build only a watch command; argument values never go through a shell."""
    if not target.strip() or _has_controls(target):
        raise CollectionError("Supply a nonempty, already authenticated Fly target alias.")
    if not fly.strip() or _has_controls(fly) or Path(fly).suffix.lower() in {".bat", ".cmd"}:
        raise CollectionError("Use the native Fly executable, not a shell or batch wrapper.")
    return [
        fly,
        f"--target={target}",
        "watch",
        f"--team={build.team}",
        f"--url={build.url}",
    ]


_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_VALUE = r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+'''
_NAME_VALUE = (
    r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|'''
    r"[^\r\n,;}\]]+?(?=[ \t]+[\w.-]+[ \t]*[:=]|[,;}\]\r\n]|$)"
)
_SECRET_KEYS = (
    r"(?:[\w-]+[_-])?(?:password|passwd|pwd|token|secret|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|connection[_-]?string|"
    r"authorization|cookie|session[_-]?id|credentials?)"
)
_IDENTITY_KEYS = (
    r"name|(?:full|first|last|display)[ _-]?name|user(?:[ _-]?name)?|"
    r"author|committer|email|(?:ip[ _-]?)?address|phone|mobile"
)


def _assignment(keys: str, value: str) -> re.Pattern[str]:
    return re.compile(
        r"""(?<![\w-])["']?(?:"""
        + keys
        + r""")["']?[ \t]*[:=][ \t]*(?P<value>"""
        + value
        + ")",
        re.IGNORECASE,
    )


_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SECRET",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
            r"(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
            re.DOTALL,
        ),
    ),
    ("SECRET", _assignment(_SECRET_KEYS, _VALUE)),
    (
        "SECRET",
        re.compile(r"--" + _SECRET_KEYS + r"(?:=|[ \t]+)(?P<value>" + _VALUE + ")", re.I),
    ),
    (
        "SECRET",
        re.compile(
            r"\b(?:authorization|proxy-authorization|cookie|set-cookie)[ \t]*:"
            r"[ \t]*(?P<value>[^\r\n]+)",
            re.IGNORECASE,
        ),
    ),
    ("SECRET", re.compile(r"\b(?:Bearer|Basic)[ \t]+(?P<value>[A-Za-z0-9._~+/\-=]+)", re.I)),
    (
        "SECRET",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"
        ),
    ),
    (
        "URL",
        re.compile(
            r"""\b(?:https?|ssh|git|s?ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|"""
            r"""redis|amqps?|file)://[^\s<>"']+""",
            re.IGNORECASE,
        ),
    ),
    (
        "EMAIL",
        re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@(?:[\w-]+\.)+[\w-]+", re.UNICODE),
    ),
    ("IDENTITY", _assignment(_IDENTITY_KEYS, _NAME_VALUE)),
    (
        "IDENTITY",
        re.compile(
            r"""(?:[A-Za-z]:[\\/]|/)(?:Users|home)[\\/](?P<value>[^\\/\r\n"'<>]+)""",
            re.IGNORECASE,
        ),
    ),
    (
        "PHONE",
        re.compile(
            r"(?<!\w)(?:\+[1-9][0-9]{0,2}[ .-]?(?:\([0-9]{1,4}\)[ .-]?)?"
            r"(?:[0-9][ .-]?){6,14}[0-9]|\([0-9]{3}\)[ .-]?[0-9]{3}[ .-][0-9]{4})(?!\w)"
        ),
    ),
    ("SSN", re.compile(r"(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])")),
)
_IP_CANDIDATE = re.compile(
    r"(?<![\w.:%])(?:[0-9A-Fa-f]*:){2,}[0-9A-Fa-f:.]*(?:%[\w.-]+)?(?![\w:%])"
    r"|(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w|\.[0-9])"
)


def normalize_text(text: str) -> str:
    """Remove terminal escapes and invisible controls before matching."""
    text = _ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "")
    return "".join(
        char
        for char in text
        if char in "\n\t" or unicodedata.category(char) not in {"Cc", "Cf", "Cs"}
    )


class Redactor:
    """Replace overlapping pattern matches with stable, per-run placeholders."""

    def __init__(self, known_values: Sequence[str] = ()) -> None:
        values = {normalize_text(value).strip() for value in known_values}
        values.discard("")
        self._known = (
            re.compile("|".join(re.escape(value) for value in sorted(values, key=len, reverse=True)), re.I)
            if values
            else None
        )

    def redact(self, text: str) -> tuple[str, dict[str, int]]:
        """Return redacted text and counts, never the source-to-placeholder map."""
        text = normalize_text(text)
        spans: list[Span] = []
        for kind, pattern in _PATTERNS:
            for match in pattern.finditer(text):
                group = "value" if "value" in pattern.groupindex else 0
                spans.append(Span(*match.span(group), kind))
        if self._known is not None:
            spans.extend(Span(*match.span(), "KNOWN") for match in self._known.finditer(text))
        for match in _IP_CANDIDATE.finditer(text):
            candidate = match.group().rstrip(".")
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            spans.append(Span(match.start(), match.start() + len(candidate), f"IPV{address.version}"))

        merged: list[Span] = []
        for span in sorted(spans, key=lambda item: (item.start, -item.end)):
            if merged and span.start < merged[-1].end:
                previous = merged[-1]
                merged[-1] = Span(previous.start, max(previous.end, span.end), previous.kind)
            else:
                merged.append(span)

        aliases: dict[tuple[str, str], str] = {}
        unique_counts: Counter[str] = Counter()
        replacements: Counter[str] = Counter()
        chunks: list[str] = []
        offset = 0
        for span in merged:
            value = text[span.start:span.end]
            key = (span.kind, value)
            if key not in aliases:
                unique_counts[span.kind] += 1
                aliases[key] = f"[REDACTED_{span.kind}_{unique_counts[span.kind]}]"
            chunks.extend((text[offset:span.start], aliases[key]))
            replacements[span.kind] += 1
            offset = span.end
        chunks.append(text[offset:])
        return "".join(chunks), dict(sorted(replacements.items()))


def read_known_values(path: Path | None) -> list[str]:
    """Read an optional private, local literal list without echoing its contents."""
    if path is None:
        return []
    try:
        with path.open("rb") as source:
            data = source.read(MAX_VALUES_BYTES + 1)
        if len(data) > MAX_VALUES_BYTES:
            raise CollectionError("The private values file exceeds 256 KiB; reduce its size.")
        values = [line.strip() for line in data.decode("utf-8-sig").splitlines() if line.strip()]
    except (OSError, UnicodeError):
        raise CollectionError(
            "Cannot read the private values file. Check its local permissions and UTF-8 encoding."
        ) from None
    if not values:
        raise CollectionError("The private values file is empty; provide values or omit the option.")
    return values


def capture_output(
    command: Sequence[str], *, timeout: float, max_bytes: int
) -> tuple[bytes, int]:
    """Capture merged stdout/stderr with a bounded queue and no raw file writes."""
    if not math.isfinite(timeout) or timeout <= 0 or max_bytes <= 0:
        raise CollectionError("Timeout and maximum capture bytes must be positive finite values.")
    executable = shutil.which(command[0]) if command else None
    if (
        executable is None
        or Path(executable).suffix.lower() in {".bat", ".cmd"}
        or (os.name == "nt" and Path(executable).suffix.lower() != ".exe")
    ):
        raise CollectionError(
            "Cannot find a native executable. Check the Fly installation and --fly path; "
            "shell and batch wrappers are not supported."
        )
    try:
        process = subprocess.Popen(
            [executable, *command[1:]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            bufsize=0,
        )
    except OSError:
        raise CollectionError(
            "Cannot start the native Fly executable. Check its installation and --fly path."
        ) from None
    stream = process.stdout
    assert stream is not None
    messages: queue.Queue[bytes | str | None] = queue.Queue(maxsize=2)
    stopped = threading.Event()

    def deliver(message: bytes | str | None) -> None:
        while not stopped.is_set():
            try:
                messages.put(message, timeout=0.1)
                return
            except queue.Full:
                continue

    def drain() -> None:
        try:
            while not stopped.is_set():
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                deliver(chunk)
        except (OSError, ValueError):
            deliver("read-error")
        finally:
            deliver(None)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    captured = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CollectionError(
                    "Collection timed out. No report was written; retry a finished build "
                    "or explicitly increase --timeout-seconds."
                )
            try:
                message = messages.get(timeout=remaining)
            except queue.Empty:
                raise CollectionError(
                    "Collection timed out. No report was written; retry a finished build "
                    "or explicitly increase --timeout-seconds."
                ) from None
            if message is None:
                break
            if isinstance(message, str):
                raise CollectionError("Reading Fly output failed. No report was written; retry collection.")
            if len(captured) + len(message) > max_bytes:
                raise CollectionError(
                    "Capture size limit exceeded. No report was written; explicitly increase "
                    "--max-bytes only if local memory capacity permits."
                )
            captured.extend(message)
        try:
            return_code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise CollectionError("Fly did not exit before the deadline. No report was written.") from None
        if return_code < 0:
            raise CollectionError("Fly was terminated by a signal. Retry collection; no report was written.")
        return bytes(captured), return_code
    finally:
        stopped.set()
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            raise CollectionError(
                "Could not stop the collection process. Stop that specific process locally; "
                "no report was written."
            ) from None
        reader.join(timeout=1)
        stream.close()


def write_report(report: dict[str, object], output_dir: Path) -> Path:
    """Atomically publish a redacted report in a new, helper-owned run directory."""
    payload = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    run_dir = Path(tempfile.mkdtemp(prefix="run-", dir=output_dir))
    pending = run_dir / "report.pending"
    destination = run_dir / "report.redacted.json"
    published = False
    try:
        descriptor = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        pending.replace(destination)
        published = True
        return destination
    finally:
        if not published:
            pending.unlink(missing_ok=True)
            run_dir.rmdir()


def collect(
    *,
    build_url: str,
    target: str,
    output_dir: Path,
    fly: str = "fly",
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    values_file: Path | None = None,
) -> tuple[Path, int]:
    """Run the user-requested collection and publish only after redaction succeeds."""
    command = build_fly_command(parse_build_url(build_url), target, fly)
    redactor = Redactor(read_known_values(values_file))
    raw, return_code = capture_output(command, timeout=timeout, max_bytes=max_bytes)
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise CollectionError(
            "Fly output is not valid UTF-8 text. No report was written; use a text-only "
            "log source rather than sharing the raw output."
        ) from None
    redacted, counts = redactor.redact(text)
    del raw, text
    report: dict[str, object] = {
        "format": "concourse-redacted-log-v1",
        "redaction_mode": "regex-best-effort",
        "warning": WARNING,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "fly_exit_code": return_code,
        "capture_scope": "stdout-and-stderr-until-process-exit",
        "build_log_completeness": "not-verified",
        "replacements": counts,
        "log_lines": redacted.splitlines(),
    }
    return write_report(report, output_dir), return_code


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; diagnostics deliberately omit inputs and exception details."""
    parser = SafeArgumentParser(
        prog="collect_logs.py",
        description="User-run Fly watch with in-memory, best-effort regex redaction.",
        epilog=WARNING,
    )
    parser.add_argument("--build-url", required=True, help="Explicit Concourse job-build URL.")
    parser.add_argument("--target", required=True, help="Already authenticated Fly target alias.")
    parser.add_argument("--fly", default="fly", help="Native Fly executable name or path.")
    parser.add_argument("--output-dir", type=Path, default=Path(".concourse-redacted"))
    parser.add_argument("--timeout-seconds", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--redact-values-file", type=Path, help="Private UTF-8 literal list; one value per line.")
    try:
        args = parser.parse_args(argv)
        report, fly_code = collect(
            build_url=args.build_url,
            target=args.target,
            output_dir=args.output_dir,
            fly=args.fly,
            timeout=args.timeout_seconds,
            max_bytes=args.max_bytes,
            values_file=args.redact_values_file,
        )
    except CollectionError as error:
        LOGGER.error("%s", error)
        return 2
    except re.error:
        LOGGER.error(
            "The redaction rules could not be applied. No report was published; "
            "fix the rules rather than sharing raw output."
        )
        return 2
    except OSError:
        LOGGER.error(
            "A local I/O operation failed. Check output-directory permissions and disk space. "
            "No new completed report is available; incomplete redacted staging files may remain."
        )
        return 2
    except KeyboardInterrupt:
        LOGGER.error("Collection interrupted. Do not use any incomplete staging file; retry collection.")
        return 130
    LOGGER.info("Report ready inside --output-dir: %s", report.relative_to(args.output_dir.resolve()))
    LOGGER.warning("%s", WARNING)
    if fly_code != 0:
        LOGGER.warning(
            "Fly exited with code %d. Its redacted output was retained; a failed build or "
            "a collection error may cause this status. Inspect the report for the distinction.",
            fly_code,
        )
        return 1
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    raise SystemExit(main())
