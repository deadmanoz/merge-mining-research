# merge-mining-research — common tasks
#
# `just` (https://github.com/casey/just) targets. Activate the venv first:
#   source .venv/bin/activate

# Activated venv assumed. Override on the command line if needed:
#   just python=python3.11 test
python := "python"

default:
    @just --list

# ── Pinned upstream data ────────────────────────────────────────────────

# Fetch remote metadata and fail if a data-sources.tsv pin is not current.
# Does not change the manifest or checked-out data.
upstream-check:
    bash scripts/manage-data-source-pins.sh check

# Move one manifest entry to its upstream default branch head, then check out
# that exact commit. The data-sources.tsv diff is intentionally reviewable.
upstream-update source="stale-blocks":
    bash scripts/manage-data-source-pins.sh update {{source}}

# Refresh the committed Bitcoin epoch nBits/time reference from mempool.space's
# public Esplora-compatible API. Scheduled CI uses the same command.
refresh-bitcoin-epoch-reference *ARGS:
    {{python}} scripts/prep/refresh_bitcoin_epoch_reference.py {{ARGS}}

# Rebuild the pending stale-block contribution sidecar against the pinned
# bitcoin-data/stale-blocks baseline.
upstream-sidecar:
    {{python}} scripts/reports/build_upstream_stale_sidecar.py

# Generate the single all-chain novelty report from pinned compact inputs.
novelty *ARGS:
    {{python}} scripts/compute_chain_novelty.py {{ARGS}}

# Verify the committed report without writing.
novelty-check:
    {{python}} scripts/compute_chain_novelty.py --check

# ── AuxPoW evidence exports ─────────────────────────────────────────────

# Offline retained-dump extraction. All destinations must remain private.
extract-huntercoin *ARGS:
    {{python}} scripts/extract/extract_huntercoin_auxpow.py {{ARGS}}

extract-xaya *ARGS:
    {{python}} scripts/extract/extract_xaya_auxpow.py {{ARGS}}

# Qbit acquisition is private and requires an explicit native endpoint.
acquire-qbit *ARGS:
    {{python}} scripts/extract/extract_qbit_auxpow.py {{ARGS}}

test-qbit:
    {{python}} -m pytest tests/test_qbit.py tests/test_qbit_acquisition.py

# Validate final coinbase output rendering without rewriting loader datasets.
validate-coinbase-outputs:
    {{python}} scripts/analysis/validate_coinbase_outputs.py

# Generate per-chain error-block observation views under
# results/analysis/error-blocks/by-chain/ (generated diagnostics, gitignored;
# the consolidated data/error-blocks/error_blocks.csv is the source of truth).
error-blocks-report *ARGS:
    {{python}} scripts/reports/report_error_blocks_by_chain.py {{ARGS}}

# Validate local error-block rules, any referenced external body evidence,
# and exact catalogue-to-observation-ledger coverage.
validate-error-blocks:
    {{python}} scripts/analysis/validate_error_blocks.py

# Reconcile and publish the complete stale-descendant parent/observation
# module. Bitcoin Core RPC credentials may be passed through as arguments or
# the normal environment. Any uncatalogued error candidate fails closed.
reconcile-stale-ancestry *ARGS:
    @{{python}} scripts/prep/publish_stale_ancestry.py {{ARGS}}

# Build normalized full-evidence artifacts and manifest (all evidence states;
# bulky, gitignored).
full-evidence:
    {{python}} scripts/reports/build_auxpow_full_evidence.py

# Build the per-chain strict/weak BTC-orphan CSVs under
# results/strict-weak-orphans/ by filtering the committed monitor-evidence
# exports to their classification=unknown rows.
strict-weak-orphans *ARGS:
    {{python}} scripts/reports/build_strict_weak_orphans.py {{ARGS}}

# Build the publication monitor-evidence exports (all available canonical rows,
# gate-accepted stales, valid descendants, and strict/weak BTC orphans).
# This fails closed unless a private archive and relevance inventory are
# available. A disposable diagnostic build must opt in explicitly with
# `--allow-partial` (and may add `--skip-canonical`).
#   just monitor-evidence --chain-archive-dir <private-chain-archive>/chains \
#     --relevance-inventory <private-relevance-inventory.csv>
monitor-evidence *ARGS:
    {{python}} scripts/reports/build_monitor_evidence.py {{ARGS}}

# Build the one-row, digest-bound ROD canonical companion in a fresh private
# output directory. All source and review paths are explicit in ARGS.
build-rod-canonical *ARGS:
    {{python}} scripts/prep/build_rod_canonical.py {{ARGS}}

# Validate and report child-header coverage across the historical chains.
child-header-coverage *ARGS:
    {{python}} scripts/reports/report_child_header_coverage.py {{ARGS}}

# ── Pool attribution ────────────────────────────────────────────────────

# Build the per-stale-block attribution export (gitignored run product;
# see docs/pool-attribution.md for the column contract).
attribute *ARGS:
    {{python}} -m stale_blocks_analysis.attribution {{ARGS}}

# ── Tests ───────────────────────────────────────────────────────────────

test:
    {{python}} -m pytest tests/

# Run tests that do not require materialized Git LFS publication payloads.
test-unit:
    {{python}} -m pytest tests/ -m "not dataset"

# Run only committed publication-dataset invariants after `git lfs pull`.
test-dataset:
    {{python}} -m pytest tests/ -m dataset

test-markers:
    {{python}} -m pytest tests/test_coinbase_markers.py -v

# Render the committed Terracoin/Fractal Compose profiles and assert their
# operational policy (noncreating binds, restart defaults, offline isolation,
# live RPC scoping and resource limits). Requires the Docker Compose CLI;
# render-only and never starts containers, builds/pulls images, or contacts
# an RPC endpoint. These tests also run as part of `just test`.
test-node-infra:
    {{python}} -m pytest tests/test_node_infra_compose.py

# ── Release hygiene ─────────────────────────────────────────────────────

# Format all Python sources with ruff.
format:
    ruff format .

# Fail when Python sources differ from ruff's canonical formatting.
format-check:
    ruff format --check .

# Lint with ruff (the focused gate CI enforces; see [tool.ruff] in pyproject).
lint:
    ruff check .

# Fail if any private-infra token (host alias, personal handle, LAN IP) leaks
# into a tracked file. Such values are redacted to placeholders like
# <archival-host>; this guards against regressions. A built-in baseline always
# covers private LAN IP ranges. Operator-specific tokens (internal host
# aliases, personal handles) are read from a gitignored .leak-tokens file, one
# extended-regex per line, so real host names never live in this public tree;
# see .leak-tokens.example. Excludes this justfile and the example, which
# necessarily name the tokens they describe.
check-leaks:
    #!/usr/bin/env bash
    set -uo pipefail
    baseline='(^|[^0-9.])(192\.168\.|10\.(0\.0|10|20|21|22)\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)[0-9]|/mnt/|archival notes|project memory'
    rfc_supernets='(10\.0\.0\.0/8|100\.64\.0\.0/10|192\.168\.0\.0/16)'
    extra=''
    if [ -f .leak-tokens ]; then
        extra=$(grep -vE '^[[:space:]]*(#|$)' .leak-tokens | paste -sd '|' -)
    fi
    hits=$(
        {
            git grep -nIE "$baseline" -- . ':!justfile' ':!.leak-tokens.example' \
                | awk -v rfc="$rfc_supernets" -v pat="$baseline" '{
                    p1 = index($0, ":")
                    rest = substr($0, p1 + 1)
                    p2 = index(rest, ":")
                    line = substr(rest, p2 + 1)
                    gsub(rfc, "", line)
                    if (line ~ pat) print $0
                }'
            if [ -n "$extra" ]; then
                git grep -nIE "$extra" -- . ':!justfile' ':!.leak-tokens.example'
            fi
        } | sort -u
    )
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits"
        echo "FAIL: private-infra token found in tracked files (see above)"
        exit 1
    fi
    echo "check-leaks: clean"
