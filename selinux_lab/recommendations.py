# SPDX-License-Identifier: MIT
"""Generate safe, defensive remediation recommendations for AVC denials.

Every recommendation prefers persistent, narrow fixes — semanage fcontext +
restorecon, semanage port, or carefully scoped booleans — over destructive
workarounds. No recommendation ever advises disabling SELinux.
"""

from typing import Final

from pydantic import BaseModel, ConfigDict

from selinux_lab.denial_classifier import DenialCategory, DenialClassification


class Recommendation(BaseModel):
    """A defensive remediation recommendation for a single AVC denial."""

    model_config = ConfigDict(frozen=True)

    summary: str
    likely_cause: str
    evidence: list[str]
    recommended_fix: str
    suggested_commands: list[str]
    do_not_do: list[str]


_BASELINE_DO_NOT_DO: Final[tuple[str, ...]] = (
    "Do not permanently disable SELinux to fix this issue.",
    "Do not run `setenforce 0` outside a controlled lab.",
    "Do not use `chmod 777` to work around SELinux — file modes are not labels.",
)


def _evidence_for(classification: DenialClassification) -> list[str]:
    record = classification.record
    items: list[str] = []
    if record.scontext is not None:
        items.append(f"Source domain: `{record.scontext.type}`")
    if record.tcontext is not None:
        items.append(f"Target type: `{record.tcontext.type}`")
    if record.permissions:
        items.append(f"Denied permission(s): `{', '.join(record.permissions)}`")
    if record.comm:
        items.append(f"Process: `{record.comm}`")
    if record.path:
        items.append(f"Path: `{record.path}`")
    elif record.name:
        items.append(f"Name: `{record.name}`")
    port = record.dest_port or record.source_port
    if port is not None:
        items.append(f"Port: `{port}`")
    if record.tclass:
        items.append(f"Object class: `{record.tclass}`")
    if record.permissive:
        items.append("Denial logged in permissive mode (would have been blocked in enforcing).")
    return items


def _content_type_for(source_type: str | None) -> str:
    """Best-guess content type label for a given source domain."""
    mapping = {
        "httpd_t": "httpd_sys_content_t",
        "nginx_t": "httpd_sys_content_t",
        "named_t": "named_zone_t",
        "postgresql_t": "postgresql_db_t",
        "mysqld_t": "mysqld_db_t",
    }
    if source_type is None:
        return "<service_content_t>"
    return mapping.get(source_type, "<service_content_t>")


def _port_type_for(source_type: str | None) -> str:
    mapping = {
        "httpd_t": "http_port_t",
        "nginx_t": "http_port_t",
        "named_t": "dns_port_t",
        "postgresql_t": "postgresql_port_t",
        "mysqld_t": "mysqld_port_t",
    }
    if source_type is None:
        return "<service_port_t>"
    return mapping.get(source_type, "<service_port_t>")


def _wrong_context_recommendation(
    classification: DenialClassification, *, nonstandard: bool
) -> Recommendation:
    record = classification.record
    source_type = record.scontext.type if record.scontext else None
    target_type = record.tcontext.type if record.tcontext else "unknown"
    content_type = _content_type_for(source_type)
    path = record.path or "/srv/demo-web"
    base_dir = path.rsplit("/", 1)[0] if "/" in path else path
    if base_dir == "":
        base_dir = "/"

    location_note = "non-standard location" if nonstandard else "standard service location"

    return Recommendation(
        summary=(
            f"The file is labeled `{target_type}` instead of `{content_type}`, "
            f"which is the label the service expects to read."
        ),
        likely_cause=(
            f"Content under `{base_dir}` lives in a {location_note} and "
            f"inherited the generic label `{target_type}`. SELinux blocks the "
            f"service domain from reading content that is not labeled for it."
        ),
        evidence=_evidence_for(classification),
        recommended_fix=(
            "Declare a persistent file-context rule with `semanage fcontext`, "
            "then apply it with `restorecon`. This survives policy reloads "
            "and full filesystem relabels."
        ),
        suggested_commands=[
            f'sudo semanage fcontext -a -t {content_type} "{base_dir}(/.*)?"',
            f"sudo restorecon -Rv {base_dir}",
            f"ls -Z {base_dir}",
        ],
        do_not_do=[
            *_BASELINE_DO_NOT_DO,
            "Do not rely on `chcon` for the final fix — it does not survive a relabel.",
        ],
    )


def _boolean_recommendation(classification: DenialClassification) -> Recommendation:
    record = classification.record
    source_type = record.scontext.type if record.scontext else "the service"
    return Recommendation(
        summary=(
            "A SELinux boolean controls this kind of access. Enabling it is "
            "one option; relabeling the content is usually cleaner."
        ),
        likely_cause=(
            f"The default policy includes a boolean that toggles whether "
            f"`{source_type}` can read this content type. The boolean is "
            f"currently off."
        ),
        evidence=_evidence_for(classification),
        recommended_fix=(
            "List the relevant booleans, ask `audit2why` which one applies, "
            "and only enable it if it genuinely matches your workflow. "
            "Otherwise relabel the content under a service-owned context."
        ),
        suggested_commands=[
            "sudo getsebool -a | grep httpd",
            "sudo audit2why < /var/log/audit/audit.log",
            "# Only if the suggested boolean truly matches your use case:",
            "sudo setsebool -P httpd_read_user_content on",
        ],
        do_not_do=[
            *_BASELINE_DO_NOT_DO,
            "Do not enable booleans you do not understand — each one widens the policy.",
        ],
    )


def _port_recommendation(classification: DenialClassification) -> Recommendation:
    record = classification.record
    source_type = record.scontext.type if record.scontext else None
    port_type = _port_type_for(source_type)
    port = record.dest_port or record.source_port or 0
    protocol = "tcp" if record.tclass == "tcp_socket" else "udp"
    service_hint = source_type or "service"

    return Recommendation(
        summary=(
            f"`{service_hint}` tried to bind to port {port}/{protocol}, which "
            f"is not labeled for its domain."
        ),
        likely_cause=(
            f"Port {port}/{protocol} is not in the `{port_type}` set, so "
            f"SELinux blocks the service from binding to it."
        ),
        evidence=_evidence_for(classification),
        recommended_fix=(
            "Add the port to the service's allowed port type with "
            "`semanage port`. Restart the service afterwards."
        ),
        suggested_commands=[
            f"sudo semanage port -l | grep {port_type}",
            f"sudo semanage port -a -t {port_type} -p {protocol} {port}",
            f"sudo systemctl restart {(source_type or 'httpd').removesuffix('_t')}",
        ],
        do_not_do=[
            *_BASELINE_DO_NOT_DO,
            (
                "Do not shoehorn the service into a random labeled port "
                "range — pick the type that matches the service."
            ),
        ],
    )


def _custom_policy_recommendation(classification: DenialClassification) -> Recommendation:
    return Recommendation(
        summary=(
            "The denial does not match a standard remediation pattern and may "
            "need a tailored policy module — after triage."
        ),
        likely_cause=(
            "An uncommon object class or permission combination is involved. "
            "The default policy may not cover this path."
        ),
        evidence=_evidence_for(classification),
        recommended_fix=(
            "Triage with `sealert` and `audit2why` first. Only consider a "
            "custom module after ruling out file contexts, booleans, and "
            "port labels. Review any generated rules before installing them."
        ),
        suggested_commands=[
            "sudo sealert -a /var/log/audit/audit.log",
            "sudo audit2why < /var/log/audit/audit.log",
            "# Only if a custom module is genuinely required, generate a starting point:",
            "sudo ausearch -m AVC --start recent | audit2allow -M my_local",
            "# Review my_local.te BEFORE installing with: sudo semodule -i my_local.pp",
        ],
        do_not_do=[
            *_BASELINE_DO_NOT_DO,
            "Do not blindly install `audit2allow` output — it can grant much more than you need.",
        ],
    )


def _unknown_recommendation(classification: DenialClassification) -> Recommendation:
    return Recommendation(
        summary="The denial could not be classified with high confidence.",
        likely_cause=(
            "Multiple causes are possible. Manual analysis with `sealert` "
            "and `audit2why` is required before any change."
        ),
        evidence=_evidence_for(classification),
        recommended_fix=(
            "Run `sealert` and `audit2why` and review the suggested "
            "explanations one at a time. Make narrow, persistent changes "
            "rather than broad ones."
        ),
        suggested_commands=[
            "sudo sealert -a /var/log/audit/audit.log",
            "sudo audit2why < /var/log/audit/audit.log",
            "sudo ausearch -m AVC -ts recent",
        ],
        do_not_do=list(_BASELINE_DO_NOT_DO),
    )


def build_recommendation(classification: DenialClassification) -> Recommendation:
    """Build a defensive recommendation for the given classification."""
    category = classification.category
    if category in {DenialCategory.WRONG_FILE_CONTEXT, DenialCategory.NONSTANDARD_PATH}:
        return _wrong_context_recommendation(
            classification, nonstandard=category == DenialCategory.NONSTANDARD_PATH
        )
    if category == DenialCategory.MISSING_BOOLEAN:
        return _boolean_recommendation(classification)
    if category == DenialCategory.PORT_LABELING:
        return _port_recommendation(classification)
    if category == DenialCategory.CUSTOM_POLICY_NEEDED:
        return _custom_policy_recommendation(classification)
    return _unknown_recommendation(classification)
