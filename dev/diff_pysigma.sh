#!/usr/bin/env bash
# Differential audit across two pySigma lines.
#
# Converts the whole SigmaHQ corpus with every pipeline and output format
# under both pySigma versions and diffs the per-rule digests. Exits non-zero
# on any difference; rule metadata (description) is excluded because
# pySigma >= 2.0 sanitizes it (see docs/limitations.md).
#
# Usage:
#   SIGMA_CORPUS_PATH=/path/to/sigma dev/diff_pysigma.sh [1.5.1] [2.4.0]
#
# Requires: python3 (>= 3.11), internet access (pip), a SigmaHQ/sigma checkout.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python3}"
OLD_VERSION="${1:-1.5.1}"
NEW_VERSION="${2:-2.4.0}"
CORPUS="${SIGMA_CORPUS_PATH:?set SIGMA_CORPUS_PATH to a SigmaHQ/sigma checkout}"

WORK_DIR="$(mktemp -d -t diff-pysigma.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

dump() {
    local version="$1" output="$2"
    local venv="${WORK_DIR}/venv-${version}"

    echo "==> ${version}: building venv" >&2
    "${PYTHON}" -m venv "${venv}"
    "${venv}/bin/pip" install --quiet "pysigma==${version}" pyyaml
    # --no-deps: the project constraint may not admit this pySigma line yet.
    "${venv}/bin/pip" install --quiet --no-deps "${REPO_ROOT}"

    echo "==> ${version}: converting corpus" >&2
    "${venv}/bin/python" "${REPO_ROOT}/dev/diff_pysigma.py" "${CORPUS}" > "${output}"
}

dump "${OLD_VERSION}" "${WORK_DIR}/old.tsv"
dump "${NEW_VERSION}" "${WORK_DIR}/new.tsv"

echo "==> diffing ${OLD_VERSION} vs ${NEW_VERSION}" >&2
if diff -u "${WORK_DIR}/old.tsv" "${WORK_DIR}/new.tsv" > "${WORK_DIR}/diff.txt"; then
    echo "OK: ${OLD_VERSION} and ${NEW_VERSION} produce identical output" >&2
else
    echo "FAIL: output differs outside rule descriptions (first 40 lines):" >&2
    head -40 "${WORK_DIR}/diff.txt" >&2
    exit 1
fi
