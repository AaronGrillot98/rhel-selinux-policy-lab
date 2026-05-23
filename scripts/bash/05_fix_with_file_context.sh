#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Apply the correct, persistent file-context rule for the lab's
#           demo web content. This is the *right* fix: declare the label
#           with 'semanage fcontext', then apply it with 'restorecon'.
#           The rule survives policy reloads and full filesystem relabels.
# Safety  : Adds one fcontext rule and relabels /srv/demo-web. No other
#           directory is touched. Idempotent — re-running the script is
#           safe and skips the add if the rule already exists.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
LAB_ROOT="/srv/demo-web"
LAB_TYPE="httpd_sys_content_t"
LAB_PATTERN="/srv/demo-web(/.*)?"
TARGET_URL="http://localhost/demo/index.html"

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

require_root() {
    if (( EUID != 0 )); then
        die "this script must be run as root or via sudo."
    fi
}

distro_id() {
    awk -F= '$1=="ID"{gsub(/"/, "", $2); print $2}' /etc/os-release 2>/dev/null
}

require_rhel_lineage() {
    if [[ ! -r /etc/os-release ]]; then
        die "cannot read /etc/os-release"
    fi
    local id
    id="$(distro_id)"
    case "${id}" in
        rhel|rocky|almalinux|centos)
            ;;
        fedora)
            warn "Fedora detected — policy may differ from RHEL 9, but ${LAB_TYPE} should still exist."
            ;;
        *)
            die "unsupported distribution (ID=${id:-unknown})."
            ;;
    esac
}

ensure_tools() {
    for t in semanage restorecon curl; do
        if ! command -v "${t}" >/dev/null 2>&1; then
            die "${t} not found. Run 01_install_lab_tools.sh first."
        fi
    done
    if [[ ! -d "${LAB_ROOT}" ]]; then
        die "${LAB_ROOT} does not exist. Run 02_create_demo_web_content.sh first."
    fi
}

apply_fcontext_rule() {
    log "Checking whether ${LAB_PATTERN} already has a file-context rule..."
    if semanage fcontext -l 2>/dev/null | grep -Fq "${LAB_PATTERN}"; then
        log "Rule already present. Skipping add."
    else
        log "Adding rule: ${LAB_TYPE} for ${LAB_PATTERN}"
        semanage fcontext -a -t "${LAB_TYPE}" "${LAB_PATTERN}"
    fi
}

apply_labels() {
    log "Running restorecon -Rv ${LAB_ROOT}"
    restorecon -Rv "${LAB_ROOT}"
    log "Current labels:"
    ls -Z "${LAB_ROOT}"
}

verify() {
    log "Verifying with HTTP request: ${TARGET_URL}"
    local status
    status="$(curl -sS -o /dev/null -w '%{http_code}' "${TARGET_URL}" || true)"
    log "HTTP status: ${status}"
    if [[ "${status}" == "200" ]]; then
        log "OK: the labeled fix resolved the denial."
    else
        warn "Expected 200 but got ${status}. Check 'ausearch -m AVC -ts recent' for remaining denials."
    fi
}

main() {
    require_root
    require_rhel_lineage
    log "=== applying persistent file-context fix ==="
    ensure_tools
    apply_fcontext_rule
    apply_labels
    verify
    log "=== fix applied ==="
    log "To roll back to the broken state for re-demoing, run 06_restore_lab.sh"
}

main "$@"
