#!/usr/bin/env python3
"""
log_parser.py — Parser for syslog-style Linux logs.

Handles standard syslog lines, e.g.:
    Dec 10 00:17:01 eilay-desktop CRON[75966]: pam_unix(cron:session): session opened for user root by (uid=0)
    Dec 10 14:11:49 eilay-desktop sshd[1074]: Accepted password for eilay from 192.168.2.10 port 65107 ssh2

Also handles "section marker" comment lines of the form:
    # # # # Example-Description: Successful SSH
These are treated as metadata that tags every subsequent log entry until the
next marker (or end of file), rather than being discarded.

Usage:
    python3 log_parser.py input.log
        Parses input.log and writes the results as JSON to a new file in the
        same directory as this script (e.g. parsed_20260722_143501.json).
        Each run creates a new, timestamped file — nothing is overwritten.

    python3 log_parser.py input.log --format csv
        Same, but writes CSV instead of JSON.

    python3 log_parser.py input.log --out /some/other/path.json
        Explicit output path, if you don't want the auto-generated one.

    python3 log_parser.py input.log --stdout
        Print to stdout instead of writing a file.
"""

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any

# Directory this script lives in — parsed output files are written here by default.
SCRIPT_DIR = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Core syslog line format:
#   <Mon> <Day> <HH:MM:SS> <host> <process>[<pid>]: <message>
# The [pid] portion is optional (not all daemons include it).
# ---------------------------------------------------------------------------
SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s\[:]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

# Section-marker / comment lines, e.g. "# # # # Example-Description: Successful SSH"
SECTION_RE = re.compile(r"^#[#\s]*(?P<key>[\w\- ]+?):\s*(?P<value>.*)$")

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


# ---------------------------------------------------------------------------
# Message-specific sub-parsers.
# Each takes the "message" text and returns a dict of extracted fields
# (or None if it doesn't match). Add more of these as new log types show up.
# ---------------------------------------------------------------------------

SSHD_AUTH_RE = re.compile(
    r"^(?P<result>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<src_ip>[\d.:a-fA-F]+)\s+port\s+(?P<port>\d+)\s+(?P<protocol>\S+)$"
)

SSHD_DISCONNECT_RE = re.compile(
    r"^Disconnected from (?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)?\s*"
    r"(?P<src_ip>[\d.:a-fA-F]+)\s+port\s+(?P<port>\d+)"
)

CRON_SESSION_RE = re.compile(
    r"^pam_unix\(cron:session\):\s+session\s+(?P<state>opened|closed)\s+for\s+user\s+"
    r"(?P<user>\S+)(?:\s+by\s+\(uid=(?P<by_uid>\d+)\))?"
)

SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?:TTY=(?P<tty>\S+)\s*;\s*)?"
    r"(?:PWD=(?P<pwd>\S+)\s*;\s*)?USER=(?P<target_user>\S+)\s*;\s*"
    r"COMMAND=(?P<command>.*)$"
)


def parse_sshd(process: str, message: str) -> Optional[Dict[str, Any]]:
    if process != "sshd":
        return None
    m = SSHD_AUTH_RE.match(message)
    if m:
        d = m.groupdict()
        return {
            "event_type": "ssh_auth",
            "auth_result": d["result"],
            "auth_method": d["method"],
            "user": d["user"],
            "invalid_user": d["invalid"] is not None,
            "src_ip": d["src_ip"],
            "src_port": int(d["port"]),
            "protocol": d["protocol"],
        }
    m = SSHD_DISCONNECT_RE.match(message)
    if m:
        d = m.groupdict()
        return {
            "event_type": "ssh_disconnect",
            "user": d.get("user"),
            "invalid_user": d.get("invalid") is not None,
            "src_ip": d["src_ip"],
            "src_port": int(d["port"]),
        }
    return None


def parse_cron(process: str, message: str) -> Optional[Dict[str, Any]]:
    if process != "CRON":
        return None
    m = CRON_SESSION_RE.match(message)
    if m:
        d = m.groupdict()
        return {
            "event_type": "cron_session",
            "session_state": d["state"],
            "user": d["user"],
            "by_uid": int(d["by_uid"]) if d["by_uid"] else None,
        }
    return None


def parse_sudo(process: str, message: str) -> Optional[Dict[str, Any]]:
    if process != "sudo":
        return None
    m = SUDO_RE.match(message)
    if m:
        d = m.groupdict()
        return {
            "event_type": "sudo_command",
            "user": d["user"],
            "tty": d.get("tty"),
            "pwd": d.get("pwd"),
            "target_user": d["target_user"],
            "command": d["command"],
        }
    return None


# Register sub-parsers in priority order.
SUB_PARSERS = [parse_sshd, parse_cron, parse_sudo]


@dataclass
class LogRecord:
    raw: str
    month: Optional[str] = None
    day: Optional[int] = None
    time: Optional[str] = None
    host: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None
    message: Optional[str] = None
    event_type: str = "generic"
    section: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    parse_error: Optional[str] = None

    def to_flat_dict(self) -> Dict[str, Any]:
        """Flattened view (details merged in) — handy for CSV export."""
        d = asdict(self)
        details = d.pop("details")
        d.update(details)
        return d


def parse_line(line: str, current_section: Optional[str]) -> LogRecord:
    m = SYSLOG_RE.match(line)
    if not m:
        return LogRecord(raw=line, section=current_section, event_type="unparsed",
                          parse_error="line did not match syslog format")

    g = m.groupdict()
    process = g["process"]
    message = g["message"]

    record = LogRecord(
        raw=line,
        month=g["month"],
        day=int(g["day"]),
        time=g["time"],
        host=g["host"],
        process=process,
        pid=int(g["pid"]) if g["pid"] else None,
        message=message,
        section=current_section,
    )

    for sub in SUB_PARSERS:
        details = sub(process, message)
        if details is not None:
            record.event_type = details.pop("event_type")
            record.details = details
            break

    return record


def parse_log(text: str) -> List[LogRecord]:
    records: List[LogRecord] = []
    current_section: Optional[str] = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\n")
        if not line.strip():
            continue

        sec = SECTION_RE.match(line.strip())
        if sec:
            # A "# # # # Key: Value" marker — update running section context
            # instead of treating it as a log line.
            current_section = sec.group("value").strip()
            continue

        records.append(parse_line(line, current_section))

    return records


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def make_output_path(fmt: str) -> Path:
    """
    Build a unique output path in the same directory as this script, e.g.
    parsed_20260722_143501.json. If two runs happen within the same second,
    a numeric suffix is appended so nothing gets overwritten.
    """
    ext = "json" if fmt == "json" else "csv"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = SCRIPT_DIR / f"parsed_{stamp}.{ext}"
    if not base.exists():
        return base

    n = 1
    while True:
        candidate = SCRIPT_DIR / f"parsed_{stamp}_{n}.{ext}"
        if not candidate.exists():
            return candidate
        n += 1


def write_json(records: List[LogRecord], out_fp):
    for r in records:
        out_fp.write(json.dumps(asdict(r)) + "\n")


def write_csv(records: List[LogRecord], out_fp):
    flat = [r.to_flat_dict() for r in records]
    # Union of all keys, preserving a stable, readable column order.
    base_cols = ["raw", "month", "day", "time", "host", "process", "pid",
                 "message", "event_type", "section", "parse_error"]
    extra_cols = sorted({k for row in flat for k in row.keys() if k not in base_cols})
    cols = base_cols + extra_cols

    writer = csv.DictWriter(out_fp, fieldnames=cols)
    writer.writeheader()
    for row in flat:
        writer.writerow({k: row.get(k, "") for k in cols})


def main():
    ap = argparse.ArgumentParser(description="Parse syslog-style Linux logs.")
    ap.add_argument("input", nargs="?", help="Path to the log file (if omitted, you'll be prompted)")
    ap.add_argument("--format", choices=["json", "csv"], default="json",
                     help="Output format (default: json lines)")
    ap.add_argument("--out", help="Explicit output file path. If omitted, a new "
                     "timestamped file is created in this script's directory.")
    ap.add_argument("--stdout", action="store_true",
                     help="Print results to stdout instead of writing a file.")
    args = ap.parse_args()

    input_path = args.input if args.input else input("Enter path to the log file: ").strip()

    with open(input_path, "r", errors="replace") as f:
        text = f.read()

    records = parse_log(text)

    if args.stdout:
        out_path = None
        out_fp = sys.stdout
    else:
        out_path = Path(args.out) if args.out else make_output_path(args.format)
        out_fp = open(out_path, "w", newline="")

    try:
        if args.format == "json":
            write_json(records, out_fp)
        else:
            write_csv(records, out_fp)
    finally:
        if out_path is not None:
            out_fp.close()

    unparsed = sum(1 for r in records if r.event_type == "unparsed")
    print(f"Parsed {len(records)} lines ({unparsed} unrecognized) from {input_path}",
          file=sys.stderr)
    if out_path is not None:
        print(f"Wrote output to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
