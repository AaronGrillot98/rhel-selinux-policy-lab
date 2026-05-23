# SPDX-License-Identifier: MIT
"""Tests for selinux_lab.recommendations."""

from pathlib import Path

from selinux_lab.audit_parser import AvcRecord
from selinux_lab.denial_classifier import classify_denial
from selinux_lab.recommendations import build_recommendation
from selinux_lab.report_writer import (
    AnalysisItem,
    write_json_report,
    write_markdown_report,
)
from selinux_lab.utils import redact_text


def _make_item(record: AvcRecord) -> AnalysisItem:
    classification = classify_denial(record)
    return AnalysisItem(classification, build_recommendation(classification))


def test_recommendation_for_wrong_context_uses_semanage(
    httpd_user_home_denial: AvcRecord,
) -> None:
    rec = build_recommendation(classify_denial(httpd_user_home_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "semanage fcontext" in joined
    assert "restorecon" in joined
    assert any("disable SELinux" in d for d in rec.do_not_do)


def test_recommendation_for_nonstandard_path_targets_srv(
    httpd_srv_default_denial: AvcRecord,
) -> None:
    rec = build_recommendation(classify_denial(httpd_srv_default_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "/srv/demo-web" in joined
    assert "httpd_sys_content_t" in joined


def test_recommendation_for_port_uses_semanage_port(
    httpd_port_denial: AvcRecord,
) -> None:
    rec = build_recommendation(classify_denial(httpd_port_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "semanage port" in joined
    assert "8888" in joined
    assert "http_port_t" in joined


def test_recommendation_for_boolean_mentions_getsebool(
    httpd_userhome_dir_denial: AvcRecord,
) -> None:
    rec = build_recommendation(classify_denial(httpd_userhome_dir_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "getsebool" in joined or "setsebool" in joined


def test_recommendation_for_custom_policy_warns_about_audit2allow(
    uncommon_class_denial: AvcRecord,
) -> None:
    rec = build_recommendation(classify_denial(uncommon_class_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "audit2allow" in joined
    assert any("blindly install" in d for d in rec.do_not_do)


def test_recommendation_for_unknown_advises_sealert(unknown_denial: AvcRecord) -> None:
    rec = build_recommendation(classify_denial(unknown_denial))
    joined = "\n".join(rec.suggested_commands)
    assert "sealert" in joined


def test_no_recommendation_ever_disables_selinux(
    httpd_user_home_denial: AvcRecord,
    httpd_port_denial: AvcRecord,
    httpd_userhome_dir_denial: AvcRecord,
    uncommon_class_denial: AvcRecord,
    unknown_denial: AvcRecord,
) -> None:
    for record in (
        httpd_user_home_denial,
        httpd_port_denial,
        httpd_userhome_dir_denial,
        uncommon_class_denial,
        unknown_denial,
    ):
        rec = build_recommendation(classify_denial(record))
        joined_cmds = " ".join(rec.suggested_commands).lower()
        assert "setenforce 0" not in joined_cmds
        assert "selinux=disabled" not in joined_cmds


def test_markdown_report_single_denial(httpd_user_home_denial: AvcRecord) -> None:
    items = [_make_item(httpd_user_home_denial)]
    output = write_markdown_report(items)
    assert output.startswith("# SELinux Denial Analysis Report")
    assert "## Summary" in output
    assert "## Recommended Fix" in output
    assert "## What Not To Do" in output


def test_markdown_report_multiple_denials(
    httpd_user_home_denial: AvcRecord, httpd_port_denial: AvcRecord
) -> None:
    items = [_make_item(httpd_user_home_denial), _make_item(httpd_port_denial)]
    output = write_markdown_report(items)
    assert "## Denial 1" in output
    assert "## Denial 2" in output
    assert "### Summary" in output


def test_markdown_report_empty_items() -> None:
    output = write_markdown_report([])
    assert "No AVC denials" in output


def test_markdown_report_writes_file(tmp_path: Path, httpd_user_home_denial: AvcRecord) -> None:
    out_path = tmp_path / "report.md"
    items = [_make_item(httpd_user_home_denial)]
    returned = write_markdown_report(items, out_path)
    assert out_path.exists()
    assert out_path.read_text(encoding="utf-8") == returned


def test_json_report_round_trips(tmp_path: Path, httpd_user_home_denial: AvcRecord) -> None:
    import json as _json

    out_path = tmp_path / "report.json"
    items = [_make_item(httpd_user_home_denial)]
    raw = write_json_report(items, out_path)
    data = _json.loads(raw)
    assert data["denial_count"] == 1
    assert data["denials"][0]["category"] == "wrong_file_context"
    assert out_path.exists()


def test_redact_text_replaces_ip_email_and_host() -> None:
    redacted = redact_text("From admin@example.com on host node-7.internal at 10.0.0.5")
    assert "@" not in redacted
    assert "10.0.0.5" not in redacted
    assert "internal" not in redacted


def test_content_type_for_unknown_service_uses_placeholder() -> None:
    """Unmapped service domain in NONSTANDARD_PATH path uses the generic placeholder."""
    from datetime import UTC, datetime

    from selinux_lab.audit_parser import AvcRecord, SeContext

    record = AvcRecord(
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        serial=1,
        result="denied",
        permissions=("read",),
        comm="weirdsvc",
        path="/srv/weird/data",
        scontext=SeContext(user="system_u", role="system_r", type="weirdsvc_t"),
        tcontext=SeContext(user="system_u", role="object_r", type="default_t"),
        tclass="file",
    )
    rec = build_recommendation(classify_denial(record))
    assert "<service_content_t>" in " ".join(rec.suggested_commands)


def test_port_type_for_unknown_service_uses_placeholder() -> None:
    """Unmapped service domain in PORT_LABELING path uses the generic placeholder."""
    from datetime import UTC, datetime

    from selinux_lab.audit_parser import AvcRecord, SeContext

    record = AvcRecord(
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        serial=2,
        result="denied",
        permissions=("name_bind",),
        comm="weirdsvc",
        source_port=9999,
        scontext=SeContext(user="system_u", role="system_r", type="weirdsvc_t"),
        tcontext=SeContext(user="system_u", role="object_r", type="unreserved_port_t"),
        tclass="tcp_socket",
    )
    rec = build_recommendation(classify_denial(record))
    assert "<service_port_t>" in " ".join(rec.suggested_commands)


def test_evidence_includes_permissive_flag_when_set() -> None:
    from selinux_lab.audit_parser import parse_audit_line

    line = (
        "type=AVC msg=audit(1700000099.000:99): avc:  denied  { read } for  "
        'pid=1 comm="srv" path="/srv/x" '
        "scontext=system_u:system_r:httpd_t:s0 "
        "tcontext=system_u:object_r:default_t:s0 "
        "tclass=file permissive=1"
    )
    record = parse_audit_line(line)
    assert record is not None
    rec = build_recommendation(classify_denial(record))
    assert any("permissive" in e.lower() for e in rec.evidence)
