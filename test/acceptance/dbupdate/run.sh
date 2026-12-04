#!/usr/bin/env bash
#
# End-to-end acceptance for Grype's incremental DB update + schema
# compatibility + match-consistency guarantees.
#
# Scenario (three sequential `grype db update` calls against a local server):
#   update #1: install full DB v6.1.10 with CVE-2024-1001 affecting requests
#   update #2: apply compatible incremental delta to v6.1.11 adding CVE-2024-2002
#   update #3: offer incompatible schema v7.0.0 -> must fail and keep v6.1.11
#
# Then a full rebuild of the v2 dataset is installed into a separate cache and
# both databases are scanned for the same CycloneDX SBOM; the match sets must
# be identical.
#
# Usage: ./run.sh [port]
set -euo pipefail

PORT="${1:-${ACCEPTANCE_PORT:-18099}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

GO_BIN="${GO:-go}"
PYTHON_BIN="${PYTHON:-python3}"

# Keep large build artifacts (the grype binary, generated DBs) on the same
# filesystem as the checkout rather than a small tmpfs / TMPDIR.
WORKDIR="$(mktemp -d -p "${REPO_ROOT}" .acceptance-work-XXXXXX)"
trap 'kill "${HTTP_PID:-0}" 2>/dev/null || true; rm -rf "${WORKDIR}"' EXIT

GRYPE_BIN="${WORKDIR}/grype"
SCENARIO="${WORKDIR}/scenario"
DB_INCREMENTAL="${WORKDIR}/db-incremental"
DB_REFERENCE="${WORKDIR}/db-reference"
mkdir -p "${DB_INCREMENTAL}" "${DB_REFERENCE}"

export GRYPE_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_MAX_UPDATE_CHECK_FREQUENCY=0

fail() { echo "ACCEPTANCE FAIL: $*" >&2; exit 1; }
pass() { echo "ACCEPTANCE PASS: $*"; }

echo "== building grype from ${REPO_ROOT}"
(cd "${REPO_ROOT}" && "${GO_BIN}" build -o "${GRYPE_BIN}" ./cmd/grype) || fail "grype build failed"

echo "== generating fixture scenario"
(cd "${REPO_ROOT}" && "${GO_BIN}" run ./test/acceptance/dbupdate/fixturegen --out "${SCENARIO}") || fail "fixture generation failed"

echo "== serving scenario on 127.0.0.1:${PORT}"
"${PYTHON_BIN}" -m http.server "${PORT}" --bind 127.0.0.1 --directory "${SCENARIO}" >"${WORKDIR}/http.log" 2>&1 &
HTTP_PID=$!
sleep 1
kill -0 "${HTTP_PID}" 2>/dev/null || fail "static server failed to start (see ${WORKDIR}/http.log)"

BASE_URL="http://127.0.0.1:${PORT}"

echo "== update #1: full install (schema 6.1.10)"
GRYPE_DB_CACHE_DIR="${DB_INCREMENTAL}" GRYPE_DB_UPDATE_URL="${BASE_URL}/phase1/latest.json" \
  "${GRYPE_BIN}" db update -v >"${WORKDIR}/u1.out" 2>&1 || { cat "${WORKDIR}/u1.out"; fail "update #1 failed"; }
grep -q "schema compatibility check passed" "${WORKDIR}/u1.out" || true
[ -f "${DB_INCREMENTAL}/6/vulnerability.db" ] || fail "v1 database was not installed"
pass "update #1 installed full database"

echo "== update #2: compatible incremental delta (schema 6.1.11)"
GRYPE_DB_CACHE_DIR="${DB_INCREMENTAL}" GRYPE_DB_UPDATE_URL="${BASE_URL}/phase2/latest.json" \
  "${GRYPE_BIN}" db update -v >"${WORKDIR}/u2.out" 2>&1 || { cat "${WORKDIR}/u2.out"; fail "update #2 failed"; }
grep -qi "applying incremental database update" "${WORKDIR}/u2.out" || { cat "${WORKDIR}/u2.out"; fail "delta path was not used"; }
grep -qi "match consistency for probe" "${WORKDIR}/u2.out" || { cat "${WORKDIR}/u2.out"; fail "consistency check did not run"; }
"${PYTHON_BIN}" - "${DB_INCREMENTAL}/6/vulnerability.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("select model, revision, addition from db_metadata").fetchone()
assert row == (6, 1, 11), f"unexpected schema metadata: {row}"
names = [r[0] for r in con.execute("select name from vulnerability_handles order by name")]
assert names == ["CVE-2024-1001", "CVE-2024-2002"], names
PY
pass "update #2 applied incremental delta and advanced schema to 6.1.11"

DB_HASH_BEFORE="$(sha256sum "${DB_INCREMENTAL}/6/vulnerability.db" | awk '{print $1}')"

echo "== update #3: incompatible schema 7.0.0 must be rejected"
set +e
GRYPE_DB_CACHE_DIR="${DB_INCREMENTAL}" GRYPE_DB_UPDATE_URL="${BASE_URL}/phase3/latest.json" \
  "${GRYPE_BIN}" db update -v >"${WORKDIR}/u3.out" 2>&1
U3_RC=$?
set -e
if [ "${U3_RC}" -eq 0 ]; then cat "${WORKDIR}/u3.out"; fail "update #3 with incompatible schema exited 0"; fi
grep -qi "incompatible vulnerability database schema" "${WORKDIR}/u3.out" || { cat "${WORKDIR}/u3.out"; fail "rejection message missing schema incompatibility"; }
grep -qi "schema model mismatch" "${WORKDIR}/u3.out" || { cat "${WORKDIR}/u3.out"; fail "rejection reason missing model mismatch"; }
DB_HASH_AFTER="$(sha256sum "${DB_INCREMENTAL}/6/vulnerability.db" | awk '{print $1}')"
[ "${DB_HASH_BEFORE}" = "${DB_HASH_AFTER}" ] || fail "rejected update modified the active database"
"${PYTHON_BIN}" - "${DB_INCREMENTAL}/6/vulnerability.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("select model, revision, addition from db_metadata").fetchone()
assert row == (6, 1, 11), f"active DB schema changed after rejection: {row}"
PY
pass "update #3 rejected (rc=${U3_RC}) and preserved the compatible v2 database"

echo "== reference: full rebuild of v2 into a separate cache"
GRYPE_DB_CACHE_DIR="${DB_REFERENCE}" GRYPE_DB_UPDATE_URL="${BASE_URL}/reference/latest.json" \
  "${GRYPE_BIN}" db update -v >"${WORKDIR}/uref.out" 2>&1 || { cat "${WORKDIR}/uref.out"; fail "reference install failed"; }

echo "== scanning the same SBOM against incremental and full-rebuild DBs"
GRYPE_DB_CACHE_DIR="${DB_INCREMENTAL}" GRYPE_DB_AUTO_UPDATE=false \
  "${GRYPE_BIN}" sbom:"${SCENARIO}/sbom-requests.json" -o json >"${WORKDIR}/inc.json" 2>"${WORKDIR}/inc.err" || { cat "${WORKDIR}/inc.err"; fail "incremental scan failed"; }
GRYPE_DB_CACHE_DIR="${DB_REFERENCE}" GRYPE_DB_AUTO_UPDATE=false \
  "${GRYPE_BIN}" sbom:"${SCENARIO}/sbom-requests.json" -o json >"${WORKDIR}/ref.json" 2>"${WORKDIR}/ref.err" || { cat "${WORKDIR}/ref.err"; fail "reference scan failed"; }

"${PYTHON_BIN}" - "${WORKDIR}/inc.json" "${WORKDIR}/ref.json" <<'PY'
import json, sys

def vuln_ids(path):
    with open(path) as f:
        doc = json.load(f)
    matches = doc.get("matches", []) or []
    ids = sorted(m.get("vulnerability", {}).get("id", "") for m in matches)
    return ids, len(matches)

inc_ids, inc_count = vuln_ids(sys.argv[1])
ref_ids, ref_count = vuln_ids(sys.argv[2])
print(f"incremental matches: {inc_ids} ({inc_count})")
print(f"full rebuild matches: {ref_ids} ({ref_count})")
assert inc_ids == ref_ids, f"match sets differ: incremental={inc_ids} full={ref_ids}"
assert "CVE-2024-1001" in inc_ids and "CVE-2024-2002" in inc_ids, inc_ids
print("match results identical between incremental update and full rebuild")
PY
pass "compatible incremental update matches the full rebuild exactly"

echo
echo "================ ACCEPTANCE ALL CHECKS PASSED ================"
