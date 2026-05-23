# SPDX-License-Identifier: MIT
"""Classify SELinux AVC denials into a small set of well-known categories.

The classifier is intentionally conservative: when in doubt it returns
``DenialCategory.UNKNOWN`` and asks the operator to triage with ``sealert``
and ``audit2why``. The goal is never to guess so confidently that we
recommend a destructive fix — categories drive *suggestions*, not actions.
"""

from enum import StrEnum
from typing import Final

from pydantic import BaseModel, ConfigDict

from selinux_lab.audit_parser import AvcRecord


class DenialCategory(StrEnum):
    """The six categories a denial can fall into."""

    WRONG_FILE_CONTEXT = "wrong_file_context"
    MISSING_BOOLEAN = "missing_boolean"
    PORT_LABELING = "port_labeling"
    NONSTANDARD_PATH = "nonstandard_path"
    CUSTOM_POLICY_NEEDED = "custom_policy_needed"
    UNKNOWN = "unknown"


class DenialClassification(BaseModel):
    """Result of classifying a single AVC record."""

    model_config = ConfigDict(frozen=True)

    category: DenialCategory
    confidence: float
    rationale: str
    record: AvcRecord


# Target types that indicate "this file was not labeled for any specific
# service" — typically user content, default content, or generic temp/var data.
_GENERIC_TARGET_TYPES: Final[frozenset[str]] = frozenset(
    {
        "user_home_t",
        "user_home_dir_t",
        "admin_home_t",
        "default_t",
        "var_t",
        "tmp_t",
        "unlabeled_t",
    }
)

# Filesystem prefixes administrators often use for service data that isn't
# under /var/www. Service domains accessing these almost always means a
# missing file-context rule.
_NONSTANDARD_PREFIXES: Final[tuple[str, ...]] = (
    "/srv/",
    "/opt/",
    "/data/",
    "/mnt/",
    "/home/",
)

# Object classes the default policy covers well. Anything outside this set is
# more likely to need a tailored module after triage.
_COMMON_CLASSES: Final[frozenset[str]] = frozenset(
    {
        "file",
        "dir",
        "lnk_file",
        "fifo_file",
        "sock_file",
        "chr_file",
        "blk_file",
        "tcp_socket",
        "udp_socket",
    }
)


def _is_service_domain(type_name: str) -> bool:
    """Heuristic: SELinux service domains end with ``_t``.

    All SELinux types end with ``_t``, so this is a coarse filter. The
    classifier combines it with other signals before drawing conclusions.
    """
    return type_name.endswith("_t")


def classify_denial(record: AvcRecord) -> DenialClassification:
    """Classify a single AVC record into one of the six categories."""
    sc = record.scontext
    tc = record.tcontext
    tclass = record.tclass
    perms = set(record.permissions)

    # Port denials — the clearest signal.
    if tclass in {"tcp_socket", "udp_socket"} and ("name_bind" in perms or "name_connect" in perms):
        tc_type = tc.type if tc else "unknown"
        return DenialClassification(
            category=DenialCategory.PORT_LABELING,
            confidence=0.95,
            rationale=(
                f"Service '{record.comm or 'unknown'}' tried to bind/connect to a "
                f"port labeled '{tc_type}', which the calling domain is not "
                f"permitted to use."
            ),
            record=record,
        )

    # File context mismatch — service domain reaching generic-labeled content.
    if (
        sc is not None
        and tc is not None
        and tclass == "file"
        and _is_service_domain(sc.type)
        and tc.type in _GENERIC_TARGET_TYPES
    ):
        # If the path is under a non-standard service prefix, treat as
        # NONSTANDARD_PATH (more specific signal). Otherwise WRONG_FILE_CONTEXT.
        if record.path is not None and any(
            record.path.startswith(p) for p in _NONSTANDARD_PREFIXES
        ):
            return DenialClassification(
                category=DenialCategory.NONSTANDARD_PATH,
                confidence=0.85,
                rationale=(
                    f"Service domain '{sc.type}' accessed '{record.path}', "
                    f"a non-standard location whose files inherited the generic "
                    f"label '{tc.type}'. A persistent file-context rule is the "
                    f"right fix."
                ),
                record=record,
            )
        return DenialClassification(
            category=DenialCategory.WRONG_FILE_CONTEXT,
            confidence=0.9,
            rationale=(
                f"'{sc.type}' tried to access content labeled '{tc.type}'. "
                f"Service files should usually carry a service-specific type "
                f"(for example 'httpd_sys_content_t' for Apache content)."
            ),
            record=record,
        )

    # Boolean candidate — httpd_t reading user_home content is a classic
    # case controlled by the httpd_read_user_content boolean.
    if (
        sc is not None
        and tc is not None
        and sc.type == "httpd_t"
        and tc.type in {"user_home_t", "user_home_dir_t"}
        and "read" in perms
    ):
        return DenialClassification(
            category=DenialCategory.MISSING_BOOLEAN,
            confidence=0.55,
            rationale=(
                "httpd_t reading content under a user's home directory is "
                "controlled by the 'httpd_read_user_content' boolean. "
                "Persistent relabeling is usually a cleaner fix, but the "
                "boolean is the standard quick option."
            ),
            record=record,
        )

    # Service touching a non-standard path even if target type isn't generic.
    if (
        sc is not None
        and record.path is not None
        and _is_service_domain(sc.type)
        and any(record.path.startswith(p) for p in _NONSTANDARD_PREFIXES)
    ):
        return DenialClassification(
            category=DenialCategory.NONSTANDARD_PATH,
            confidence=0.7,
            rationale=(
                f"Service domain '{sc.type}' accessed '{record.path}', a "
                f"non-standard location. A persistent file-context rule is "
                f"likely needed."
            ),
            record=record,
        )

    # Uncommon object class — likely needs a tailored module after triage.
    if tclass is not None and tclass not in _COMMON_CLASSES:
        return DenialClassification(
            category=DenialCategory.CUSTOM_POLICY_NEEDED,
            confidence=0.4,
            rationale=(
                f"Denial involves the uncommon class '{tclass}'. "
                f"After triage, a tailored policy module may be required."
            ),
            record=record,
        )

    return DenialClassification(
        category=DenialCategory.UNKNOWN,
        confidence=0.2,
        rationale=(
            "The denial does not match a high-confidence pattern. "
            "Inspect with 'sealert -a' and 'audit2why' before acting."
        ),
        record=record,
    )
