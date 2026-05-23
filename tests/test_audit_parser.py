# SPDX-License-Identifier: MIT
"""Tests for selinux_lab.audit_parser."""

from pathlib import Path

from selinux_lab.audit_parser import (
    SeContext,
    parse_audit_line,
    parse_audit_log,
    parse_audit_text,
)
from selinux_lab.utils import safe_int, truncate


def test_secontext_parse_full() -> None:
    ctx = SeContext.parse("system_u:system_r:httpd_t:s0")
    assert ctx is not None
    assert ctx.user == "system_u"
    assert ctx.role == "system_r"
    assert ctx.type == "httpd_t"
    assert ctx.level == "s0"
    assert str(ctx) == "system_u:system_r:httpd_t:s0"


def test_secontext_parse_with_mcs_level() -> None:
    ctx = SeContext.parse("system_u:system_r:httpd_t:s0:c0.c1023")
    assert ctx is not None
    assert ctx.level == "s0:c0.c1023"


def test_secontext_parse_short_returns_none() -> None:
    assert SeContext.parse("only_two:parts") is None
    assert SeContext.parse("") is None


def test_parse_audit_line_simple_read_denial() -> None:
    line = (
        "type=AVC msg=audit(1700000000.123:456): avc:  denied  { read } for  "
        'pid=1234 comm="httpd" name="index.html" dev="dm-0" ino=12345 '
        "scontext=system_u:system_r:httpd_t:s0 "
        "tcontext=unconfined_u:object_r:user_home_t:s0 "
        "tclass=file permissive=0"
    )
    record = parse_audit_line(line)
    assert record is not None
    assert record.result == "denied"
    assert record.permissions == ("read",)
    assert record.pid == 1234
    assert record.comm == "httpd"
    assert record.name == "index.html"
    assert record.dev == "dm-0"
    assert record.ino == 12345
    assert record.scontext is not None
    assert record.scontext.type == "httpd_t"
    assert record.tcontext is not None
    assert record.tcontext.type == "user_home_t"
    assert record.tclass == "file"
    assert record.permissive is False
    assert record.raw_line == line


def test_parse_audit_line_multiple_perms_and_permissive_flag() -> None:
    line = (
        "type=AVC msg=audit(1700000001.000:999): avc:  denied  { read write open } for  "
        'pid=22 comm="srv" path="/srv/x" '
        "scontext=system_u:system_r:srv_t:s0 "
        "tcontext=system_u:object_r:default_t:s0 "
        "tclass=file permissive=1"
    )
    record = parse_audit_line(line)
    assert record is not None
    assert record.permissions == ("read", "write", "open")
    assert record.permissive is True
    assert record.path == "/srv/x"


def test_parse_audit_line_port_denial() -> None:
    line = (
        "type=AVC msg=audit(1700000002.000:101): avc:  denied  { name_bind } for  "
        'pid=33 comm="httpd" src=8888 '
        "scontext=system_u:system_r:httpd_t:s0 "
        "tcontext=system_u:object_r:unreserved_port_t:s0 "
        "tclass=tcp_socket permissive=0"
    )
    record = parse_audit_line(line)
    assert record is not None
    assert record.source_port == 8888
    assert record.tclass == "tcp_socket"


def test_parse_audit_line_ignores_non_avc() -> None:
    assert parse_audit_line("") is None
    assert parse_audit_line("   ") is None
    assert parse_audit_line("type=SYSCALL msg=audit(123.456:789): arch=...") is None
    assert parse_audit_line("time->Mon Nov 13 12:00:00 2023") is None
    assert parse_audit_line("----") is None


def test_parse_audit_line_malformed_returns_none() -> None:
    # type=AVC present but missing the rest of the structure.
    assert parse_audit_line("type=AVC msg=garbage") is None


def test_parse_audit_text_skips_non_avc_lines(raw_audit_log_text: str) -> None:
    records = parse_audit_text(raw_audit_log_text)
    assert len(records) == 2
    assert records[0].permissions == ("read",)
    assert records[1].permissions == ("name_bind",)


def test_parse_audit_log_reads_file(tmp_path: Path, raw_audit_log_text: str) -> None:
    log_file = tmp_path / "audit.log"
    log_file.write_text(raw_audit_log_text, encoding="utf-8")
    records = parse_audit_log(log_file)
    assert len(records) == 2


def test_safe_int_helpers() -> None:
    assert safe_int(None) is None
    assert safe_int("42") == 42
    assert safe_int("not-a-number") is None


def test_truncate_helper() -> None:
    assert truncate("hello", 100) == "hello"
    assert truncate("hello world", 5) == "he..."
    assert truncate("hi", 0) == ""
    assert truncate("hi", 2) == "hi"
    assert truncate("abcd", 3) == "abc"
