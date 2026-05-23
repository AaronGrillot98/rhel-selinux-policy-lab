# SPDX-License-Identifier: MIT
"""Parser for SELinux AVC (Access Vector Cache) audit records.

Handles two on-disk formats:

1. Raw lines from /var/log/audit/audit.log, e.g.::

    type=AVC msg=audit(1700000000.123:456): avc:  denied  { read } for  pid=...

2. Output from ``ausearch -m AVC`` (or ``ausearch -i -m AVC``), which
   interleaves ``time->...`` separators and ``type=SYSCALL`` siblings
   alongside AVC lines.

Non-AVC lines are silently skipped. Each AVC line becomes an
``AvcRecord`` — a frozen pydantic model with typed access to the fields
downstream classification and reporting code needs.
"""

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from selinux_lab.utils import safe_int

_AVC_LINE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"type=AVC\s+msg=audit\("
    r"(?P<ts>\d+\.\d+):(?P<serial>\d+)"
    r"\):\s+avc:\s+(?P<result>denied|granted)\s+"
    r"\{\s*(?P<perms>[^}]+?)\s*\}\s+for\s+(?P<body>.+)$"
)

_FIELD_QUOTED: Final[re.Pattern[str]] = re.compile(r'(\w+)="([^"]*)"')
_FIELD_BARE: Final[re.Pattern[str]] = re.compile(r"(\w+)=([^\s\"]+)")


class SeContext(BaseModel):
    """An SELinux security context: user:role:type:level."""

    model_config = ConfigDict(frozen=True)

    user: str
    role: str
    type: str
    level: str = "s0"

    @classmethod
    def parse(cls, raw: str) -> "SeContext | None":
        """Parse a ``user:role:type[:level]`` string. Returns None on malformed input."""
        parts = raw.split(":")
        if len(parts) < 3:
            return None
        return cls(
            user=parts[0],
            role=parts[1],
            type=parts[2],
            level=":".join(parts[3:]) if len(parts) > 3 else "s0",
        )

    def __str__(self) -> str:
        return f"{self.user}:{self.role}:{self.type}:{self.level}"


class AvcRecord(BaseModel):
    """A single SELinux AVC record parsed from the audit log."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    serial: int
    result: str
    permissions: tuple[str, ...]
    pid: int | None = None
    comm: str | None = None
    executable: str | None = None
    path: str | None = None
    name: str | None = None
    dev: str | None = None
    ino: int | None = None
    source_port: int | None = None
    dest_port: int | None = None
    scontext: SeContext | None = None
    tcontext: SeContext | None = None
    tclass: str | None = None
    permissive: bool = False
    raw_line: str = Field(default="", repr=False)


def _extract_fields(body: str) -> dict[str, str]:
    """Pull key=value pairs out of the body of an AVC line.

    Quoted values are extracted first; bare values fill in the rest without
    overwriting previously-seen keys.
    """
    fields: dict[str, str] = {}
    for match in _FIELD_QUOTED.finditer(body):
        fields[match.group(1)] = match.group(2)

    stripped = _FIELD_QUOTED.sub("", body)
    for match in _FIELD_BARE.finditer(stripped):
        key = match.group(1)
        if key not in fields:
            fields[key] = match.group(2)
    return fields


def parse_audit_line(line: str) -> AvcRecord | None:
    """Parse a single audit log line. Returns None if not an AVC record."""
    stripped = line.strip()
    if not stripped or "type=AVC" not in stripped:
        return None

    match = _AVC_LINE_PATTERN.search(stripped)
    if match is None:
        return None

    ts_seconds = float(match.group("ts"))
    serial = int(match.group("serial"))
    result = match.group("result")
    permissions = tuple(p for p in match.group("perms").split() if p)
    body = match.group("body")

    fields = _extract_fields(body)
    scontext_raw = fields.get("scontext")
    tcontext_raw = fields.get("tcontext")

    return AvcRecord(
        timestamp=datetime.fromtimestamp(ts_seconds, tz=UTC),
        serial=serial,
        result=result,
        permissions=permissions,
        pid=safe_int(fields.get("pid")),
        comm=fields.get("comm"),
        executable=fields.get("exe"),
        path=fields.get("path"),
        name=fields.get("name"),
        dev=fields.get("dev"),
        ino=safe_int(fields.get("ino")),
        source_port=safe_int(fields.get("src")),
        dest_port=safe_int(fields.get("dest")),
        scontext=SeContext.parse(scontext_raw) if scontext_raw else None,
        tcontext=SeContext.parse(tcontext_raw) if tcontext_raw else None,
        tclass=fields.get("tclass"),
        permissive=fields.get("permissive", "0") == "1",
        raw_line=stripped,
    )


def parse_audit_text(text: str) -> list[AvcRecord]:
    """Parse multi-line audit/ausearch text. Returns one AvcRecord per AVC line."""
    records: list[AvcRecord] = []
    for line in text.splitlines():
        record = parse_audit_line(line)
        if record is not None:
            records.append(record)
    return records


def parse_audit_log(path: str | Path) -> list[AvcRecord]:
    """Read an audit log file and parse its AVC records."""
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_audit_text(text)
