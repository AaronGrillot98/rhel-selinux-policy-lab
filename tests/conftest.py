# SPDX-License-Identifier: MIT
"""Shared pytest fixtures for selinux_lab tests."""

from datetime import UTC, datetime

import pytest
from selinux_lab.audit_parser import AvcRecord, SeContext


@pytest.fixture
def httpd_context() -> SeContext:
    return SeContext(user="system_u", role="system_r", type="httpd_t", level="s0")


@pytest.fixture
def user_home_context() -> SeContext:
    return SeContext(user="unconfined_u", role="object_r", type="user_home_t", level="s0")


@pytest.fixture
def default_t_context() -> SeContext:
    return SeContext(user="unconfined_u", role="object_r", type="default_t", level="s0")


@pytest.fixture
def unreserved_port_context() -> SeContext:
    return SeContext(user="system_u", role="object_r", type="unreserved_port_t", level="s0")


@pytest.fixture
def httpd_user_home_denial(httpd_context: SeContext, user_home_context: SeContext) -> AvcRecord:
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC),
        serial=456,
        result="denied",
        permissions=("read",),
        pid=1234,
        comm="httpd",
        name="index.html",
        scontext=httpd_context,
        tcontext=user_home_context,
        tclass="file",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def httpd_srv_default_denial(httpd_context: SeContext, default_t_context: SeContext) -> AvcRecord:
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 5, tzinfo=UTC),
        serial=457,
        result="denied",
        permissions=("read",),
        pid=2222,
        comm="httpd",
        path="/srv/demo-web/index.html",
        scontext=httpd_context,
        tcontext=default_t_context,
        tclass="file",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def httpd_port_denial(httpd_context: SeContext, unreserved_port_context: SeContext) -> AvcRecord:
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 10, tzinfo=UTC),
        serial=458,
        result="denied",
        permissions=("name_bind",),
        pid=3333,
        comm="httpd",
        source_port=8888,
        scontext=httpd_context,
        tcontext=unreserved_port_context,
        tclass="tcp_socket",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def httpd_userhome_dir_denial(httpd_context: SeContext) -> AvcRecord:
    """A denial whose target is a *directory* with user_home_dir_t — drives the boolean path."""
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 15, tzinfo=UTC),
        serial=459,
        result="denied",
        permissions=("read",),
        pid=4444,
        comm="httpd",
        path="/home/labuser/public_html",
        scontext=httpd_context,
        tcontext=SeContext(
            user="unconfined_u", role="object_r", type="user_home_dir_t", level="s0"
        ),
        tclass="dir",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def uncommon_class_denial(httpd_context: SeContext) -> AvcRecord:
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 20, tzinfo=UTC),
        serial=460,
        result="denied",
        permissions=("setattr",),
        pid=5555,
        comm="httpd",
        scontext=httpd_context,
        tcontext=SeContext(user="system_u", role="object_r", type="bin_t", level="s0"),
        tclass="process",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def unknown_denial() -> AvcRecord:
    """A denial that should fall through every heuristic to UNKNOWN."""
    return AvcRecord(
        timestamp=datetime(2024, 1, 1, 12, 0, 25, tzinfo=UTC),
        serial=461,
        result="denied",
        permissions=("getattr",),
        pid=6666,
        comm="someproc",
        scontext=SeContext(
            user="unconfined_u", role="unconfined_r", type="unconfined_t", level="s0"
        ),
        tcontext=SeContext(user="system_u", role="object_r", type="etc_t", level="s0"),
        tclass="file",
        permissive=False,
        raw_line="<test fixture>",
    )


@pytest.fixture
def raw_audit_log_text() -> str:
    return (
        "type=AVC msg=audit(1700000000.123:456): avc:  denied  { read } for  "
        'pid=1234 comm="httpd" name="index.html" dev="dm-0" ino=12345 '
        "scontext=system_u:system_r:httpd_t:s0 "
        "tcontext=unconfined_u:object_r:user_home_t:s0 "
        "tclass=file permissive=0\n"
        "----\n"
        "time->Mon Nov 13 12:00:10 2023\n"
        "type=SYSCALL msg=audit(1700000010.456:457): arch=c000003e syscall=42\n"
        "type=AVC msg=audit(1700000010.456:457): avc:  denied  { name_bind } for  "
        'pid=2345 comm="httpd" src=8888 '
        "scontext=system_u:system_r:httpd_t:s0 "
        "tcontext=system_u:object_r:unreserved_port_t:s0 "
        "tclass=tcp_socket permissive=0\n"
        "# A comment-like line that should be ignored\n"
        "\n"
    )
