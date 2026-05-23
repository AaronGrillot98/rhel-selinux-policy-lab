# SPDX-License-Identifier: MIT
"""Render analysis results as Markdown or JSON.

An ``AnalysisItem`` is the pair returned by ``classify_denial`` /
``build_recommendation`` for a single AVC record. ``write_markdown_report``
formats one or many items for human review; ``write_json_report`` emits a
machine-readable equivalent for automation.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from selinux_lab.denial_classifier import DenialClassification
from selinux_lab.recommendations import Recommendation


class AnalysisItem(NamedTuple):
    """A single classified denial paired with its recommendation."""

    classification: DenialClassification
    recommendation: Recommendation


def _render_single(item: AnalysisItem, lines: list[str], *, header_prefix: str = "## ") -> None:
    """Render one item's sections into the given line buffer."""
    clf = item.classification
    rec = item.recommendation

    lines.append(f"{header_prefix}Summary")
    lines.append("")
    lines.append(rec.summary)
    lines.append("")
    lines.append(f"{header_prefix}Likely Cause")
    lines.append("")
    lines.append(rec.likely_cause)
    lines.append("")
    lines.append(f"{header_prefix}Evidence")
    lines.append("")
    if rec.evidence:
        for entry in rec.evidence:
            lines.append(f"- {entry}")
    else:
        lines.append("- No structured evidence extracted.")
    lines.append("")
    lines.append(f"{header_prefix}Classifier")
    lines.append("")
    lines.append(f"- Category: `{clf.category.value}`")
    lines.append(f"- Confidence: `{clf.confidence:.2f}`")
    lines.append(f"- Rationale: {clf.rationale}")
    lines.append("")
    lines.append(f"{header_prefix}Recommended Fix")
    lines.append("")
    lines.append(rec.recommended_fix)
    lines.append("")
    lines.append(f"{header_prefix}Suggested Commands")
    lines.append("")
    lines.append("```bash")
    for command in rec.suggested_commands:
        lines.append(command)
    lines.append("```")
    lines.append("")
    lines.append(f"{header_prefix}What Not To Do")
    lines.append("")
    for entry in rec.do_not_do:
        lines.append(f"- {entry}")
    lines.append("")


def write_markdown_report(
    items: Sequence[AnalysisItem],
    path: Path | str | None = None,
) -> str:
    """Render items as Markdown. If ``path`` is given, also write to disk."""
    lines: list[str] = ["# SELinux Denial Analysis Report", ""]

    if not items:
        lines.append("_No AVC denials were found in the supplied input._")
        lines.append("")
        output = "\n".join(lines)
        if path is not None:
            Path(path).write_text(output, encoding="utf-8")
        return output

    if len(items) == 1:
        _render_single(items[0], lines, header_prefix="## ")
    else:
        lines.append(f"Analyzed **{len(items)}** AVC denial record(s).")
        lines.append("")
        for idx, item in enumerate(items, start=1):
            lines.append(f"## Denial {idx}")
            lines.append("")
            _render_single(item, lines, header_prefix="### ")

    output = "\n".join(lines).rstrip() + "\n"
    if path is not None:
        Path(path).write_text(output, encoding="utf-8")
    return output


def write_json_report(
    items: Sequence[AnalysisItem],
    path: Path | str | None = None,
) -> str:
    """Render items as JSON. If ``path`` is given, also write to disk."""
    payload: dict[str, object] = {
        "schema": "selinux-lab/v1",
        "denial_count": len(items),
        "denials": [
            {
                "category": item.classification.category.value,
                "confidence": item.classification.confidence,
                "rationale": item.classification.rationale,
                "record": item.classification.record.model_dump(mode="json"),
                "recommendation": item.recommendation.model_dump(),
            }
            for item in items
        ],
    }
    output = json.dumps(payload, indent=2, default=str)
    if path is not None:
        Path(path).write_text(output, encoding="utf-8")
    return output
