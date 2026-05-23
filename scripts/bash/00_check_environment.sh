#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Read-only environment check for the rhel-selinux-policy-lab.
#           Confirms the host is in the RHEL 9 lineage (Rocky/Alma/CentOS
#           Stream 9 / RHEL 9), or Fedora (with a warning), and reports the
#           SELinux mode, key tool availability, and Python version.
# Safety  : Read-only. Does not install, modify, or delete anything.
# Run as  : Regular user (no sudo required for the checks performed here).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"

on_exit() {
    local rc=$?
    if (( rc != 0 )); then
        printf '\n[%s] failed with exit code %d.\n' "${SCRIPT_NAME}" "${rc}" >&2
    fi
}
trap on_exit EXIT

log()  { printf '[%s] %s\n' "${SCRIPT_NAME}" "$*"; }
warn() { printf '[%s] WARN: %s\n' "${SCRIPT_NAME}" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "${SCRIPT_NAME}" "$*" >&2; exit 1; }

distro_id() {
    # Read /etc/os-release without sourcing it.
    awk -F= '$1=="ID"{gsub(/"/, "", $2); print $2}' /etc/os-release 2>/dev/null
}

distro_pretty() {
    awk -F= '$1=="PRETTY_NAME"{gsub(/"/, "", $2); print $2}' /etc/os-release 2>/dev/null
}

check_distro() {
    if [[ ! -r /etc/os-release ]]; then
        die "cannot read /etc/os-release — is this a supported Linux distribution?"
    fi
    local id pretty
    id="$(distro_id)"
    pretty="$(distro_pretty)"
    log "Distribution: ${pretty:-unknown} (ID=${id:-unknown})"

    case "${id}" in
        rhel|rocky|almalinux|centos)
            log "OK: RHEL-lineage detected. The lab is validated for this family."
            ;;
        fedora)
            warn "Fedora detected. Fedora ships a newer selinux-policy than RHEL 9;"
            warn "some types and booleans may differ. The lab still works, but"
            warn "validate scripts on Rocky 9 / AlmaLinux 9 before tagging a release."
            ;;
        *)
            die "unsupported distribution (ID=${id:-unknown}). Supported: rhel, rocky, almalinux, centos, fedora."
            ;;
    esac
}

check_selinux_mode() {
    if ! command -v getenforce >/dev/null 2>&1; then
        warn "getenforce not found — SELinux userspace tools are not installed."
        warn "Run 01_install_lab_tools.sh next."
        return 0
    fi
    local mode
    mode="$(getenforce 2>/dev/null || echo Unknown)"
    log "SELinux mode: ${mode}"
    case "${mode}" in
        Enforcing)
            log "OK: SELinux is enforcing. The lab will exercise real denials."
            ;;
        Permissive)
            warn "SELinux is permissive — denials will be logged but not blocked."
            warn "Run 'sudo setenforce 1' to enforce for the duration of the lab."
            ;;
        Disabled)
            die "SELinux is disabled. This lab cannot run. Re-enable SELinux first."
            ;;
        *)
            warn "Unknown SELinux mode: ${mode}"
            ;;
    esac
}

check_tools() {
    local tools=(ausearch sealert audit2why audit2allow semanage restorecon getsebool setsebool curl)
    local missing=()
    for t in "${tools[@]}"; do
        if command -v "${t}" >/dev/null 2>&1; then
            log "tool present : ${t}"
        else
            log "tool missing : ${t}"
            missing+=("${t}")
        fi
    done
    if (( ${#missing[@]} > 0 )); then
        warn "Missing tools: ${missing[*]}"
        warn "Run 01_install_lab_tools.sh to install them."
    fi
}

check_python() {
    if ! command -v python3 >/dev/null 2>&1; then
        warn "python3 not found. The Python CLI requires Python 3.11+."
        return 0
    fi
    local major minor version
    major="$(python3 -c 'import sys; print(sys.version_info[0])')"
    minor="$(python3 -c 'import sys; print(sys.version_info[1])')"
    version="${major}.${minor}"
    log "Python: ${version}"
    if (( major < 3 )) || { (( major == 3 )) && (( minor < 11 )); }; then
        warn "Python ${version} is older than the project's minimum of 3.11."
    fi
}

main() {
    log "=== environment check ==="
    check_distro
    check_selinux_mode
    check_tools
    check_python
    log "=== environment check complete ==="
}

main "$@"
