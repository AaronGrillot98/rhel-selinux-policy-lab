# SPDX-License-Identifier: MIT
"""Tests for selinux_lab.denial_classifier."""

from selinux_lab.audit_parser import AvcRecord
from selinux_lab.denial_classifier import DenialCategory, classify_denial


def test_port_denial_is_classified_as_port_labeling(httpd_port_denial: AvcRecord) -> None:
    result = classify_denial(httpd_port_denial)
    assert result.category == DenialCategory.PORT_LABELING
    assert result.confidence >= 0.9
    assert "8888" not in result.rationale  # rationale stays generic
    assert "bind" in result.rationale.lower() or "port" in result.rationale.lower()


def test_wrong_file_context_for_httpd_reading_user_home(
    httpd_user_home_denial: AvcRecord,
) -> None:
    result = classify_denial(httpd_user_home_denial)
    assert result.category == DenialCategory.WRONG_FILE_CONTEXT
    assert result.confidence >= 0.8


def test_nonstandard_path_when_under_srv(
    httpd_srv_default_denial: AvcRecord,
) -> None:
    result = classify_denial(httpd_srv_default_denial)
    assert result.category == DenialCategory.NONSTANDARD_PATH
    assert "/srv/" in result.rationale or "srv" in result.rationale


def test_missing_boolean_path_for_dir_under_home(
    httpd_userhome_dir_denial: AvcRecord,
) -> None:
    result = classify_denial(httpd_userhome_dir_denial)
    assert result.category == DenialCategory.MISSING_BOOLEAN


def test_uncommon_class_routes_to_custom_policy(uncommon_class_denial: AvcRecord) -> None:
    result = classify_denial(uncommon_class_denial)
    assert result.category == DenialCategory.CUSTOM_POLICY_NEEDED


def test_unknown_falls_through(unknown_denial: AvcRecord) -> None:
    result = classify_denial(unknown_denial)
    assert result.category == DenialCategory.UNKNOWN
    assert result.confidence < 0.5


def test_classification_carries_record(httpd_user_home_denial: AvcRecord) -> None:
    result = classify_denial(httpd_user_home_denial)
    assert result.record is httpd_user_home_denial


def test_outer_nonstandard_path_when_target_type_is_not_generic() -> None:
    """Service domain under /opt with a non-generic target hits NONSTANDARD_PATH."""
    from datetime import UTC, datetime

    from selinux_lab.audit_parser import AvcRecord, SeContext

    record = AvcRecord(
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        serial=10,
        result="denied",
        permissions=("read",),
        comm="httpd",
        path="/opt/myapp/data.log",
        scontext=SeContext(user="system_u", role="system_r", type="httpd_t"),
        tcontext=SeContext(user="system_u", role="object_r", type="var_log_t"),
        tclass="file",
    )
    result = classify_denial(record)
    assert result.category == DenialCategory.NONSTANDARD_PATH
