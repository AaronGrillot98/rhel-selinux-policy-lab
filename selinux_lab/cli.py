# SPDX-License-Identifier: MIT
"""Typer-based command line for the SELinux lab.

Exposes four subcommands:

* ``analyze <path>`` — parse an audit log and render Markdown (default) or JSON.
* ``explain <topic>`` — short explanations of core SELinux concepts.
* ``checklist`` — print a triage checklist.
* ``mock-demo`` — run an offline demo against built-in fake audit data.

Both ``selinux-lab ...`` (entry point) and ``python -m selinux_lab.cli ...``
invocations work and are equivalent.
"""

from pathlib import Path
from typing import Annotated, Final

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from selinux_lab import __version__
from selinux_lab.audit_parser import parse_audit_log, parse_audit_text
from selinux_lab.denial_classifier import classify_denial
from selinux_lab.recommendations import build_recommendation
from selinux_lab.report_writer import (
    AnalysisItem,
    write_json_report,
    write_markdown_report,
)

app: typer.Typer = typer.Typer(
    help="SELinux audit-log analysis lab — defensive, educational.",
    add_completion=False,
    no_args_is_help=True,
)
console: Console = Console()

# Bundled sample audit content for `mock-demo`. Uses RFC 5737 TEST-NET-1
# (192.0.2.x) addresses and the placeholder hostname `lab-host` to make it
# obvious this is fake data.
_MOCK_LOG: Final[str] = (
    "type=AVC msg=audit(1700000000.123:456): avc:  denied  { read } for  "
    'pid=1234 comm="httpd" name="index.html" dev="dm-0" ino=12345 '
    "scontext=system_u:system_r:httpd_t:s0 "
    "tcontext=unconfined_u:object_r:user_home_t:s0 "
    "tclass=file permissive=0\n"
    "type=AVC msg=audit(1700000010.456:457): avc:  denied  { name_bind } for  "
    'pid=2345 comm="httpd" src=8888 '
    "scontext=system_u:system_r:httpd_t:s0 "
    "tcontext=system_u:object_r:unreserved_port_t:s0 "
    "tclass=tcp_socket permissive=0\n"
    "type=AVC msg=audit(1700000020.789:458): avc:  denied  { read } for  "
    'pid=3456 comm="httpd" path="/srv/demo-web/index.html" dev="dm-0" '
    "ino=99999 scontext=system_u:system_r:httpd_t:s0 "
    "tcontext=unconfined_u:object_r:default_t:s0 "
    "tclass=file permissive=0\n"
)

_EXPLAIN_TOPICS: Final[dict[str, tuple[str, str]]] = {
    "avc": (
        "AVC Denials",
        (
            "AVC (Access Vector Cache) denials are SELinux's way of saying "
            "'I blocked this'. Each entry records the source domain, target "
            "type, denied permission, and object class involved. AVC records "
            "show up in /var/log/audit/audit.log whenever the audit daemon "
            "is running. Use 'ausearch -m AVC -ts recent' to filter them, "
            "'audit2why' for guidance, and 'sealert' for a human-readable "
            "explanation."
        ),
    ),
    "contexts": (
        "SELinux Contexts",
        (
            "An SELinux context has four parts: user:role:type:level. For "
            "most troubleshooting, the type is what matters. Files carry a "
            "type (e.g. httpd_sys_content_t) and processes run as a type "
            "(e.g. httpd_t). Type enforcement decides which process types "
            "can perform which actions on which file types. View labels "
            "with 'ls -Z' and 'ps -eZ'."
        ),
    ),
    "booleans": (
        "SELinux Booleans",
        (
            "SELinux booleans are pre-built switches the policy ships with. "
            "They let admins toggle optional behaviors without writing "
            "custom policy. List them with 'sudo getsebool -a'. Persist a "
            "change with 'sudo setsebool -P <boolean> on'. Only enable "
            "booleans you understand — each one expands the policy surface."
        ),
    ),
    "modes": (
        "SELinux Modes",
        (
            "SELinux has three modes: enforcing, permissive, and disabled. "
            "Enforcing blocks violations and logs them. Permissive only "
            "logs — useful for short-term debugging, never as a permanent "
            "state. Disabled turns SELinux off entirely; on RHEL 9+ this "
            "requires a kernel parameter and should generally be avoided "
            "on production systems."
        ),
    ),
    "chcon": (
        "chcon vs semanage fcontext",
        (
            "'chcon' changes a file's label immediately but does not store "
            "the change in policy — a relabel (touch /.autorelabel + reboot, "
            "or 'restorecon -RF /') will revert it. Use 'semanage fcontext "
            '-a -t <type> "<path>(/.*)?"\' to record the rule, then '
            "'restorecon -Rv <path>' to apply it. That fix is persistent."
        ),
    ),
    "dontaudit": (
        "dontaudit rules",
        (
            "Some denials are silenced by 'dontaudit' rules to keep logs "
            "quiet. If you suspect a denial is happening but not appearing, "
            "temporarily disable dontaudit with 'sudo semodule -DB', "
            "reproduce, then re-enable with 'sudo semodule -B'. Do not "
            "leave dontaudit disabled in normal operation."
        ),
    ),
}


def _build_items(records_text: str | None = None, path: Path | None = None) -> list[AnalysisItem]:
    if path is not None:
        records = parse_audit_log(path)
    elif records_text is not None:
        records = parse_audit_text(records_text)
    else:
        records = []

    items: list[AnalysisItem] = []
    for record in records:
        classification = classify_denial(record)
        items.append(AnalysisItem(classification, build_recommendation(classification)))
    return items


def _render_summary_table(items: list[AnalysisItem]) -> None:
    table = Table(title=f"SELinux Denial Summary ({len(items)} record(s))")
    table.add_column("#", justify="right")
    table.add_column("Category")
    table.add_column("Confidence", justify="right")
    table.add_column("Process")
    table.add_column("Path / Port")

    for idx, item in enumerate(items, start=1):
        record = item.classification.record
        if record.path:
            location = record.path
        elif record.name:
            location = record.name
        elif record.dest_port is not None:
            location = f"port {record.dest_port}/{record.tclass}"
        elif record.source_port is not None:
            location = f"port {record.source_port}/{record.tclass}"
        else:
            location = "-"
        table.add_row(
            str(idx),
            item.classification.category.value,
            f"{item.classification.confidence:.2f}",
            record.comm or "-",
            location,
        )
    console.print(table)


@app.command()
def analyze(
    log_path: Annotated[
        Path,
        typer.Argument(
            help="Path to a SELinux audit log file (audit.log or ausearch output).",
            exists=False,
        ),
    ],
    save: Annotated[
        Path | None,
        typer.Option("--save", help="Write the report to this file as well as stdout."),
    ] = None,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit JSON instead of Markdown."),
    ] = False,
) -> None:
    """Analyze a SELinux audit log and produce a Markdown or JSON report."""
    if not log_path.exists():
        console.print(f"[red]Audit log not found:[/red] {log_path}")
        raise typer.Exit(code=1)

    items = _build_items(path=log_path)

    if json_out:
        output = write_json_report(items, save)
        # Plain print so stdout stays valid JSON.
        print(output)
        return

    if not items:
        console.print("[yellow]No AVC records found in this log.[/yellow]")
        if save is not None:
            write_markdown_report(items, save)
            console.print(f"[green]Empty report written to[/green] {save}")
        return

    _render_summary_table(items)
    markdown = write_markdown_report(items, save)
    if save is not None:
        console.print(f"\n[green]Markdown report saved to[/green] {save}")
    else:
        console.print()
        console.print(markdown)


@app.command()
def explain(
    topic: Annotated[
        str,
        typer.Argument(
            help="Topic to explain: avc, contexts, booleans, modes, chcon, dontaudit.",
        ),
    ],
) -> None:
    """Print a short, beginner-friendly explanation of an SELinux topic."""
    entry = _EXPLAIN_TOPICS.get(topic.lower())
    if entry is None:
        console.print(f"[red]Unknown topic:[/red] {topic}")
        console.print("Known topics: " + ", ".join(sorted(_EXPLAIN_TOPICS)))
        raise typer.Exit(code=1)
    title, body = entry
    console.print(Panel(body, title=title, expand=False))


@app.command()
def checklist() -> None:
    """Print a quick SELinux triage checklist."""
    items: tuple[str, ...] = (
        "Confirm SELinux is enforcing:  `getenforce`",
        "List the file's current label:  `ls -Z <path>`",
        "Look up recent denials:  `sudo ausearch -m AVC -ts recent`",
        "Get a human-readable explanation:  `sudo sealert -a /var/log/audit/audit.log`",
        "Ask audit2why for guidance:  `sudo audit2why < /var/log/audit/audit.log`",
        "Prefer `semanage fcontext` + `restorecon` for persistent fixes.",
        "Use `chcon` only as a temporary check — it does not survive a relabel.",
        "Reach for booleans only when one matches your actual workflow.",
        "Never permanently disable SELinux as a 'fix'.",
    )
    table = Table(title="SELinux Triage Checklist", show_header=False)
    table.add_column("Step", overflow="fold")
    for idx, entry in enumerate(items, start=1):
        table.add_row(f"{idx}. {entry}")
    console.print(table)


@app.command("mock-demo")
def mock_demo() -> None:
    """Run an offline demo using built-in fake audit data (no Linux required)."""
    console.print(
        Panel(
            f"rhel-selinux-policy-lab v{__version__}\n"
            "Offline mock demo — no Red Hat host, no SELinux, and no root required.\n"
            "All data is synthetic.",
            title="Mock Demo",
            expand=False,
        )
    )
    items = _build_items(records_text=_MOCK_LOG)
    _render_summary_table(items)
    console.print()
    console.print(write_markdown_report(items))


@app.command()
def version() -> None:
    """Print the installed selinux-lab version."""
    console.print(f"selinux-lab {__version__}")


if __name__ == "__main__":
    app()
