# SPDX-License-Identifier: MIT
"""rhel-selinux-policy-lab — SELinux audit log analysis and remediation lab.

A defensive, educational toolkit for understanding and fixing SELinux AVC
denials on Red Hat Enterprise Linux 9 and its rebuilds (Rocky, AlmaLinux,
CentOS Stream). All analysis is read-only; no script in this package
modifies SELinux policy, files, or services.
"""

from selinux_lab.audit_parser import (
    AvcRecord,
    SeContext,
    parse_audit_line,
    parse_audit_log,
    parse_audit_text,
)
from selinux_lab.denial_classifier import (
    DenialCategory,
    DenialClassification,
    classify_denial,
)
from selinux_lab.recommendations import Recommendation, build_recommendation
from selinux_lab.report_writer import (
    AnalysisItem,
    write_json_report,
    write_markdown_report,
)

__version__ = "0.1.0"

__all__ = [
    "AnalysisItem",
    "AvcRecord",
    "DenialCategory",
    "DenialClassification",
    "Recommendation",
    "SeContext",
    "__version__",
    "build_recommendation",
    "classify_denial",
    "parse_audit_line",
    "parse_audit_log",
    "parse_audit_text",
    "write_json_report",
    "write_markdown_report",
]
