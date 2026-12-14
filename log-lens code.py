"""log-lens: Single-file CLI log analyzer and error triage tool."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

_LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+\[(?P<level>[A-Z]+)\]"
    r"(?:\s+(?P<logger>[A-Za-z0-9_.:-]+))?\s*:\s*(?P<msg>.*)$"
)

_CONTINUATION_RE = re.compile(r"^(?:\s+|Traceback \(most recent call last\):|\w+Error:)")

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_ID_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{16,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_LINE_NUM_RE = re.compile(r", line \d+")


@dataclass(frozen=True)
class LogEntry:
    timestamp: datetime | None
    level: str
    message: str
    fingerprint: str
    raw: str


@dataclass
class ErrorGroup:
    fingerprint: str
    level: str
    sample_message: str
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def record(self, ts: datetime | None) -> None:
        self.count += 1
        if ts is not None:
            if self.first_seen is None or ts < self.first_seen:
                self.first_seen = ts
            if self.last_seen is None or ts > self.last_seen:
                self.last_seen = ts


@dataclass
class TriageReport:
    total_lines_parsed: int = 0
    matched_entries: int = 0
    groups: dict[str, ErrorGroup] = field(default_factory=dict)

    def top_groups(self, limit: int = 10) -> list[ErrorGroup]:
        return sorted(
            self.groups.values(),
            key=lambda g: (-g.count, g.fingerprint),
        )[:limit]


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def normalize_message(text: str) -> str:
    """Strip high-cardinality tokens so identical error patterns share a fingerprint."""
    normalized_lines: list[str] = []
    for line in text.splitlines():
        s = _LINE_NUM_RE.sub(", line <N>", line)
        s = _UUID_RE.sub("<UUID>", s)
        s = _HEX_ID_RE.sub("<HEX>", s)
        s = _IPV4_RE.sub("<IP>", s)
        s = _NUM_RE.sub("<N>", s)
        normalized_lines.append(s.strip())
    return "\n".join(normalized_lines)


def compute_fingerprint(level: str, message: str) -> str:
    """Return a short deterministic hash for grouping similar errors."""
    canonical = f"{level.upper()}\n{normalize_message(message)}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _try_parse_json_line(line: str) -> tuple[datetime | None, str, str] | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    ts = _parse_timestamp(
        str(data.get("timestamp") or data.get("ts") or data.get("time") or "")
        or None
    )
    level = str(data.get("level") or data.get("severity") or "INFO").upper()
    msg = str(data.get("message") or data.get("msg") or data.get("error") or stripped)
    stack = data.get("stack") or data.get("traceback") or data.get("exc_info")
    if stack:
        msg = f"{msg}\n{stack}"
    return ts, level, msg


def _build_entry(
    ts: datetime | None,
    level: str,
    msg_parts: list[str],
    raw_parts: list[str],
) -> LogEntry:
    message = "\n".join(msg_parts).strip()
    raw = "\n".join(raw_parts)
    return LogEntry(
        timestamp=ts,
        level=level.upper(),
        message=message,
        fingerprint=compute_fingerprint(level, message),
        raw=raw,
    )


def parse_log_stream(lines: Iterable[str]) -> Iterator[LogEntry]:
    """Yield structured LogEntry objects from a line stream without loading all into RAM."""
    current_ts: datetime | None = None
    current_level: str | None = None
    msg_parts: list[str] = []
    raw_parts: list[str] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line.strip() and current_level is None:
            continue

        json_parsed = _try_parse_json_line(line)
        if json_parsed is not None:
            if current_level is not None:
                yield _build_entry(current_ts, current_level, msg_parts, raw_parts)
                current_ts = current_level = None
                msg_parts, raw_parts = [], []
            ts, level, msg = json_parsed
            yield _build_entry(ts, level, [msg], [line])
            continue

        match = _LOG_LINE_RE.match(line)
        if match:
            if current_level is not None:
                yield _build_entry(current_ts, current_level, msg_parts, raw_parts)
            current_ts = _parse_timestamp(match.group("ts"))
            current_level = match.group("level").upper()
            msg_parts = [match.group("msg")]
            raw_parts = [line]
        elif current_level is not None and _CONTINUATION_RE.match(line):
            msg_parts.append(line)
            raw_parts.append(line)
        elif current_level is not None and line.strip():
            msg_parts.append(line)
            raw_parts.append(line)
        else:
            fallback_fp = compute_fingerprint("UNKNOWN", line)
            yield LogEntry(
                timestamp=None,
                level="UNKNOWN",
                message=line.strip(),
                fingerprint=fallback_fp,
                raw=line,
            )

    if current_level is not None:
        yield _build_entry(current_ts, current_level, msg_parts, raw_parts)


def aggregate_entries(
    entries: Iterable[LogEntry],
    *,
    levels: set[str] | None = None,
    since: datetime | None = None,
) -> TriageReport:
    """Filter entries by level and timestamp, then group by fingerprint."""
    allowed_levels = {lvl.upper() for lvl in levels} if levels else None
    report = TriageReport()

    for entry in entries:
        report.total_lines_parsed += 1
        if allowed_levels and entry.level.upper() not in allowed_levels:
            continue
        if since is not None and entry.timestamp is not None and entry.timestamp < since:
            continue

        report.matched_entries += 1
        group = report.groups.get(entry.fingerprint)
        if group is None:
            group = ErrorGroup(
                fingerprint=entry.fingerprint,
                level=entry.level,
                sample_message=entry.message,
            )
            report.groups[entry.fingerprint] = group
        group.record(entry.timestamp)

    return report


def _parse_since(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _format_text(report: TriageReport, top: int) -> str:
    lines = [
        f"Scanned entries: {report.total_lines_parsed} | Matched: {report.matched_entries} | Unique patterns: {len(report.groups)}",
        "-" * 72,
    ]
    groups = report.top_groups(top)
    if not groups:
        lines.append("No matching log patterns found.")
        return "\n".join(lines)

    for rank, grp in enumerate(groups, start=1):
        first = grp.first_seen.isoformat() if grp.first_seen else "n/a"
        last = grp.last_seen.isoformat() if grp.last_seen else "n/a"
        summary_msg = grp.sample_message.splitlines()[0][:100]
        lines.append(
            f"{rank}. [{grp.level}] count={grp.count} fp={grp.fingerprint} ({first} -> {last})"
        )
        lines.append(f"   {summary_msg}")
    return "\n".join(lines)


def _format_json(report: TriageReport, top: int) -> str:
    payload = {
        "total_lines_parsed": report.total_lines_parsed,
        "matched_entries": report.matched_entries,
        "unique_patterns": len(report.groups),
        "top_errors": [
            {
                "fingerprint": grp.fingerprint,
                "level": grp.level,
                "count": grp.count,
                "first_seen": grp.first_seen.isoformat() if grp.first_seen else None,
                "last_seen": grp.last_seen.isoformat() if grp.last_seen else None,
                "sample_message": grp.sample_message,
            }
            for grp in report.top_groups(top)
        ],
    }
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-lens",
        description="Stream log files and group repeated errors by fingerprint.",
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        default="-",
        help="Path to log file, or '-' to read from stdin (default: '-')",
    )
    parser.add_argument(
        "--level",
        action="append",
        dest="levels",
        help="Filter by log level (repeatable, e.g., --level ERROR --level WARNING)",
    )
    parser.add_argument(
        "--since",
        help="Only include entries at or after ISO-8601 timestamp (e.g., 2026-12-14T00:00:00Z)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top error groups to show (default: 10)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    since_dt = _parse_since(args.since)

    if args.logfile == "-":
        report = aggregate_entries(
            parse_log_stream(sys.stdin),
            levels=set(args.levels) if args.levels else None,
            since=since_dt,
        )
    else:
        path = Path(args.logfile)
        if not path.is_file():
            print(f"Error: file not found: {path}", file=sys.stderr)
            return 2
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            report = aggregate_entries(
                parse_log_stream(handle),
                levels=set(args.levels) if args.levels else None,
                since=since_dt,
            )

    output = _format_json(report, args.top) if args.format == "json" else _format_text(report, args.top)
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())