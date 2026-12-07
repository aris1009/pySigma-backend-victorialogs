#!/usr/bin/env bash
# End-to-end packaging round-trip via the `sigma` CLI.
#
# Builds a wheel, installs it into a throwaway venv together with sigma-cli,
# and asserts that:
#   1. `sigma list targets` lists target `victoria_logs` and plugin `victorialogs`
#   2. `sigma convert -t victoria_logs <fixture>` produces the expected LogsQL
#
# Catches packaging regressions the pure-Python unit suite misses
# (missing files in the wheel, broken entry-point declarations, dropped
# `py.typed` markers, etc.).
#
# Usage:
#   tests/test_sigma_cli_integration.sh
#
# Environment:
#   SIGMA_CLI_VERSION  pin sigma-cli (e.g. 3.1.0); default: latest
#   PYSIGMA_VERSION    pin pySigma (e.g. 2.4.0); default: whatever sigma-cli resolves
#
# Requires: python3 (>=3.11), pip, internet access to install sigma-cli.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="$(mktemp -d -t sigma-cli-itest.XXXXXX)"
trap 'rm -rf "${VENV_DIR}"' EXIT

echo "==> building venv at ${VENV_DIR}"
python3 -m venv "${VENV_DIR}"
# shellcheck disable=SC1091
. "${VENV_DIR}/bin/activate"

echo "==> upgrading pip + build"
pip install --quiet --upgrade pip build

echo "==> building wheel from ${REPO_ROOT}"
WHEEL_DIR="${VENV_DIR}/wheel"
mkdir -p "${WHEEL_DIR}"
python -m build --wheel --outdir "${WHEEL_DIR}" "${REPO_ROOT}" >/dev/null

echo "==> installing wheel + sigma-cli"
SIGMA_CLI_SPEC="sigma-cli"
if [[ -n "${SIGMA_CLI_VERSION:-}" ]]; then
    SIGMA_CLI_SPEC="sigma-cli==${SIGMA_CLI_VERSION}"
fi
pip install --quiet "${SIGMA_CLI_SPEC}"

if [[ -n "${PYSIGMA_VERSION:-}" ]]; then
    # Force the pySigma line under test. Needed while the project still
    # declares pysigma<2, because pip would otherwise backtrack to an older
    # sigma-cli to satisfy it.
    echo "==> pinning pySigma ${PYSIGMA_VERSION}"
    pip install --quiet "pysigma==${PYSIGMA_VERSION}"
fi

INSTALLED_PYSIGMA="$(python -c 'import importlib.metadata as m; print(m.version("pysigma"))')"
echo "==> pySigma ${INSTALLED_PYSIGMA}"
if [[ -n "${PYSIGMA_VERSION:-}" && "${INSTALLED_PYSIGMA}" != "${PYSIGMA_VERSION}" ]]; then
    echo "FAIL: expected pySigma ${PYSIGMA_VERSION}, got ${INSTALLED_PYSIGMA}" >&2
    exit 1
fi

# --no-deps keeps the wheel's own pin from re-resolving the environment we
# just set up; sigma-cli already provides pySigma and PyYAML.
pip install --quiet --no-deps "${WHEEL_DIR}"/*.whl

# sigma-cli derives the convert target identifier from the backend class
# name (VictoriaLogsBackend -> "victoria_logs"), which is *not* the same
# as the pyproject entry-point name ("victorialogs"). Both must show up
# in `sigma list targets` for the CLI integration to work end-to-end.
TARGET_ID="victoria_logs"
PLUGIN_NAME="victorialogs"

echo "==> sigma list targets"
LIST_OUT="$(sigma list targets)"
echo "${LIST_OUT}"
if ! grep -qw "${TARGET_ID}" <<<"${LIST_OUT}"; then
    echo "FAIL: sigma did not list target identifier ${TARGET_ID}" >&2
    exit 1
fi
if ! grep -qw "${PLUGIN_NAME}" <<<"${LIST_OUT}"; then
    echo "FAIL: sigma did not list plugin ${PLUGIN_NAME}" >&2
    exit 1
fi

echo "==> sigma list pipelines ${TARGET_ID}"
PIPELINES_OUT="$(sigma list pipelines "${TARGET_ID}")"
echo "${PIPELINES_OUT}"
# A pipeline is only usable with a target if its allowed_backends contains the
# target identifier. Checking the listing catches an identifier drift that the
# unit tests cannot see (they run without sigma-cli's target resolution).
for pipeline in \
    victorialogs_caddy \
    victorialogs_journald \
    victorialogs_podman \
    victorialogs_suricata \
    victorialogs_windows_eventlog
do
    if ! grep -qw "${pipeline}" <<<"${PIPELINES_OUT}"; then
        echo "FAIL: pipeline ${pipeline} is not allowed for target ${TARGET_ID}" >&2
        exit 1
    fi
done

FIXTURE="${VENV_DIR}/rule.yml"
cat >"${FIXTURE}" <<'YAML'
title: itest-fixture
status: test
logsource:
    category: test
detection:
    sel:
        fieldA: valueA
    condition: sel
YAML

echo "==> sigma convert -t ${TARGET_ID} ${FIXTURE}"
CONVERT_OUT="$(sigma convert -t "${TARGET_ID}" "${FIXTURE}")"
echo "${CONVERT_OUT}"
EXPECTED='fieldA:="valueA"'
if [[ "${CONVERT_OUT}" != *"${EXPECTED}"* ]]; then
    echo "FAIL: expected output to contain ${EXPECTED}, got: ${CONVERT_OUT}" >&2
    exit 1
fi

PIPELINE_FIXTURE="${VENV_DIR}/pipeline-rule.yml"
cat >"${PIPELINE_FIXTURE}" <<'YAML'
title: itest-pipeline-fixture
status: test
logsource:
    category: process_creation
    product: linux
detection:
    sel:
        CommandLine: /bin/true
    condition: sel
YAML

echo "==> sigma convert -t ${TARGET_ID} -p victorialogs_journald ${PIPELINE_FIXTURE}"
PIPELINE_OUT="$(sigma convert -t "${TARGET_ID}" -p victorialogs_journald "${PIPELINE_FIXTURE}")"
echo "${PIPELINE_OUT}"
EXPECTED_PIPELINE='_CMDLINE:="/bin/true"'
if [[ "${PIPELINE_OUT}" != *"${EXPECTED_PIPELINE}"* ]]; then
    echo "FAIL: expected pipeline output to contain ${EXPECTED_PIPELINE}, got: ${PIPELINE_OUT}" >&2
    exit 1
fi

echo "==> sigma convert -t ${TARGET_ID} -f vmalert ${FIXTURE}"
VMALERT_OUT="$(sigma convert -t "${TARGET_ID}" -f vmalert "${FIXTURE}")"
echo "${VMALERT_OUT}"
for needle in 'type: vlogs' 'alert: itest_fixture' '| stats count() as matches'; do
    if [[ "${VMALERT_OUT}" != *"${needle}"* ]]; then
        echo "FAIL: vmalert output missing '${needle}': ${VMALERT_OUT}" >&2
        exit 1
    fi
done

echo "==> OK"
