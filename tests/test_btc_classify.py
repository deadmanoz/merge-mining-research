"""Unit tests for the shared per-chain classifier driver.

Exercises ``classify_candidates`` and ``run_classifier`` with a fully canned
fake RPC (no network). Verifies stale/unknown tagging, the prev-height+1
override, the non-skippable nBits gate (VALID/REJECTED), and the output column
order.
"""

from __future__ import annotations

import csv
from dataclasses import replace
import importlib.util
from pathlib import Path
import struct
import sys

import pytest

from stale_blocks_analysis.auxpow_chainid import (
    hash_from_header_bytes,
    hash_to_display_hex,
)
from stale_blocks_analysis.auxpow_parse import ChildHeaderValidationError
from stale_blocks_analysis.btc_classify import (
    _ordered_batch_responses,
    classify_candidates,
    normalize_bits_hex,
    output_columns,
    route_rejected_stale_rows,
    run_classifier,
    write_classifier_outputs,
)
from stale_blocks_analysis.btc_nbits_validation import NBITS_MISMATCH_PREFIX
from stale_blocks_analysis.btc_stale_validation import PLACEMENT_REJECTION
from stale_blocks_analysis.config import BIP34_HEIGHT, CHAIN_SPECS, ChainSpec

# Regtest-style easy target so synthetic headers pass the PoW filter roughly
# half the time; we pick nonces that pass.
REGTEST_BITS = 0x207FFFFF
OTHER_EASY_BITS = 0x207FFFFE


def _canonical_hash(height: int) -> str:
    return f"{height:064x}"


def _make_header(prev_display_hex: str, nonce: int, bits: int = REGTEST_BITS) -> str:
    """Build an 80-byte header hex with a chosen prev hash, nonce, and bits."""
    prev_internal = bytes.fromhex(prev_display_hex)[::-1]
    raw = (
        struct.pack("<i", 4)
        + prev_internal
        + b"\x11" * 32
        + struct.pack("<I", 1_700_000_000)
        + struct.pack("<I", bits)
        + struct.pack("<I", nonce)
    )
    return raw.hex()


def _meets(header_hex: str) -> bool:
    from stale_blocks_analysis.btc_classify import _meets_btc_difficulty

    return _meets_btc_difficulty(header_hex)


def _header_hash(header_hex: str) -> str:
    return hash_to_display_hex(hash_from_header_bytes(bytes.fromhex(header_hex)))


def _passing_header(prev_display_hex: str, bits: int = REGTEST_BITS) -> tuple[str, str]:
    """Return ``(header_hex, header_hash_display)`` for a PoW-passing header."""
    for nonce in range(10_000):
        hx = _make_header(prev_display_hex, nonce, bits=bits)
        if _meets(hx):
            return hx, _header_hash(hx)
    raise AssertionError("no passing header found")


class FakeRpc:
    """Canned getblockhash / getblockheader responder.

    ``headers`` maps a block-hash -> header dict (with at least ``height`` and
    ``bits``); a hash present here is "known to the node" (canonical or a
    canonical prev). ``height_to_hash`` maps a height -> canonical block hash,
    used by the nBits gate's getblockhash lookups.
    """

    def __init__(self, headers: dict[str, dict], height_to_hash: dict[int, str]):
        self.headers = headers
        self.height_to_hash = height_to_hash
        self.calls: list[dict] = []

    def batch(self, calls: list[dict]) -> list:
        self.calls.extend(calls)
        out = []
        for c in calls:
            method = c["method"]
            params = c.get("params", [])
            if method == "getblockheader":
                result = self.headers.get(params[0])
                if result is not None:
                    result = {
                        "hash": params[0],
                        "mediantime": 1_699_999_999,
                        **result,
                    }
            elif method == "getblockhash":
                result = self.height_to_hash.get(int(params[0]))
            elif method == "getblockcount":
                result = max(self.height_to_hash, default=0)
            else:
                result = None
            error = None
            if method == "getblockheader" and result is None:
                error = {"code": -5, "message": "Block not found"}
            out.append(
                {"jsonrpc": "1.0", "id": c["id"], "result": result, "error": error}
            )
        out.sort(key=lambda r: r["id"])
        return out


def _candidate(
    header_hex: str, header_hash: str, prev_hash: str, height: str, child_h: str
) -> dict:
    raw = bytes.fromhex(header_hex)
    bits = int.from_bytes(raw[72:76], "little")
    child_time = 1_600_000_000 + int(child_h)
    child_header = (
        struct.pack("<I", 1)
        + b"\x33" * 32
        + b"\x44" * 32
        + struct.pack("<III", child_time, 0x1D00FFFF, int(child_h))
    )
    return {
        "btc_height": height,
        "btc_header_hash": header_hash,
        "btc_prev_hash": prev_hash,
        "btc_time": "1700000000",
        "btc_bits": f"{bits:08x}",
        "coinbase_scriptsig_hex": "abcd",
        "coinbase_outputs": "51:5000000000",
        "btc_header_hex": header_hex,
        "ixc_height": child_h,
        "child_block_hash": hash_from_header_bytes(child_header).hex(),
        "child_header_hex": child_header.hex(),
        "child_block_time": str(child_time),
        "child_nbits": "1d00ffff",
    }


# ---------------------------------------------------------------------------
# classify_candidates
# ---------------------------------------------------------------------------


def test_classify_candidates_tags_canonical_stale_unknown():
    # canonical header: known to node
    canon_hex, canon_hash = _passing_header("00" * 32)
    # stale header: prev is a known canonical block at height 499 -> override 500
    prev_known = "aa" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    # unknown header: prev unknown to node
    prev_unknown = "bb" * 32
    unknown_hex, unknown_hash = _passing_header(prev_unknown)

    headers = {
        canon_hash: {
            "height": 1000,
            "bits": "1a00ffff",
            "confirmations": 1,
        },  # canonical
        prev_known: {
            "height": 499,
            "bits": "1b0404cb",
            "confirmations": 2,
        },  # stale's prev
    }
    rpc = FakeRpc(headers, height_to_hash={})

    candidates = [
        _candidate(canon_hex, canon_hash, "00" * 32, "999", "10"),
        _candidate(stale_hex, stale_hash, prev_known, "12345", "20"),
        _candidate(unknown_hex, unknown_hash, prev_unknown, "0", "30"),
    ]
    results = classify_candidates(candidates, rpc)

    by_hash = {r["btc_header_hash"]: r for r in results}
    # canonical is a distinct output, with Core's height authoritative
    assert by_hash[canon_hash]["classification"] == "canonical"
    assert by_hash[canon_hash]["btc_height"] == "1000"  # overrides 999
    # stale tagged + prev+1 override
    assert by_hash[stale_hash]["classification"] == "stale"
    assert by_hash[stale_hash]["btc_height"] == "500"  # 499 + 1, overrides 12345
    # unknown tagged
    assert by_hash[unknown_hash]["classification"] == "unknown"


def test_classify_candidates_empty():
    rpc = FakeRpc({}, {})
    assert classify_candidates([], rpc) == []


def test_classify_candidates_active_parent_requires_height():
    import pytest

    prev_known = "cc" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    headers = {prev_known: {"bits": "1b0404cb", "confirmations": 1}}
    rpc = FakeRpc(headers, {})
    candidates = [_candidate(stale_hex, stale_hash, prev_known, "777", "1")]
    with pytest.raises(ValueError, match="lacks a valid height"):
        classify_candidates(candidates, rpc)


def test_classify_candidates_known_side_chain_header_is_not_canonical():
    prev_known = "dd" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    headers = {
        stale_hash: {"height": 500, "bits": "1b0404cb", "confirmations": -1},
        prev_known: {"height": 499, "bits": "1b0404cb", "confirmations": 2},
    }
    rpc = FakeRpc(headers, {})
    results = classify_candidates(
        [_candidate(stale_hex, stale_hash, prev_known, "500", "1")], rpc
    )
    assert results[0]["classification"] == "stale"
    assert results[0]["btc_height"] == "500"


def test_classify_candidates_side_chain_parent_is_unknown():
    side_parent = "ee" * 32
    candidate_hex, candidate_hash = _passing_header(side_parent)
    rpc = FakeRpc(
        {
            side_parent: {
                "height": 499,
                "bits": "1b0404cb",
                "confirmations": -1,
            }
        },
        {},
    )
    results = classify_candidates(
        [_candidate(candidate_hex, candidate_hash, side_parent, "500", "1")], rpc
    )
    assert results[0]["classification"] == "unknown"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("btc_header_hash", "ff" * 32),
        ("btc_prev_hash", "ee" * 32),
        ("btc_time", "1"),
        ("btc_bits", "1d00ffff"),
    ],
)
def test_classify_candidates_direct_call_corroborates_header(field, value):
    header_hex, header_hash = _passing_header("aa" * 32)
    candidate = _candidate(header_hex, header_hash, "aa" * 32, "500", "1")
    candidate[field] = value

    with pytest.raises(ValueError, match=f"{field} does not match"):
        classify_candidates([candidate], FakeRpc({}, {}))


def test_classify_candidates_direct_call_requires_self_pow():
    failing = next(
        header
        for nonce in range(10_000)
        if not _meets(header := _make_header("aa" * 32, nonce))
    )
    candidate = _candidate(failing, _header_hash(failing), "aa" * 32, "500", "1")

    with pytest.raises(ValueError, match="does not satisfy"):
        classify_candidates([candidate], FakeRpc({}, {}))


def test_classify_candidates_rejects_incomplete_batch_without_omission():
    first_hex, first_hash = _passing_header("aa" * 32)
    second_hex, second_hash = _passing_header("bb" * 32)

    class IncompleteRpc(FakeRpc):
        def batch(self, calls):
            return super().batch(calls)[:-1]

    candidates = [
        _candidate(first_hex, first_hash, "aa" * 32, "500", "1"),
        _candidate(second_hex, second_hash, "bb" * 32, "501", "2"),
    ]
    with pytest.raises(ValueError, match="missing ids"):
        classify_candidates(candidates, IncompleteRpc({}, {}))


@pytest.mark.parametrize(
    ("responses", "message"),
    [
        ([{"id": 0}, {"id": 0}], "duplicate id"),
        ([{"id": 0}, {"id": 2}], "invalid id"),
        ([{"id": 0}, {"id": True}], "invalid id"),
    ],
)
def test_batch_response_ids_must_be_unique_and_in_range(responses, message):
    with pytest.raises(ValueError, match=message):
        _ordered_batch_responses(responses, expected_count=2, method="getblockheader")


# ---------------------------------------------------------------------------
# output_columns
# ---------------------------------------------------------------------------


def test_output_columns_order_with_height_col():
    cols = output_columns("ixc_height")
    assert cols == [
        "btc_height",
        "btc_header_hash",
        "btc_prev_hash",
        "btc_time",
        "btc_bits",
        "coinbase_scriptsig_hex",
        "coinbase_outputs",
        "btc_header_hex",
        "ixc_height",
        "child_block_hash",
        "child_header_hex",
        "child_block_time",
        "child_nbits",
        "classification",
        "validation_status",
        "expected_nbits",
    ]


def test_output_columns_requires_height_col():
    with pytest.raises(ValueError, match="height_col must be a non-empty"):
        output_columns(None)


# ---------------------------------------------------------------------------
# run_classifier
# ---------------------------------------------------------------------------


def _spec(tmp_path, in_path, out_path) -> ChainSpec:
    from pathlib import Path

    return ChainSpec(
        key="ixcoin",
        display_name="ixcoin",
        height_column="ixc_height",
        chain_id=3,
        activation_height=45_001,
        attribution_mode="coinbase",
        input_csv=Path(in_path),
        output_csv=Path(out_path),
        validated_csv=Path(tmp_path) / "validated.csv",
    )


def _write_input(path, rows):
    fields = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def test_run_classifier_full_pipeline_with_nbits_gate(tmp_path):
    # Two stale candidates sharing a known prev at height 499 (=> btc_height 500).
    # One stale uses the canonical nBits (VALID), one uses a mismatched nBits
    # (REJECTED by the gate). One unknown and one canonical header are mixed in.
    prev_known = "aa" * 32
    prev_unknown = "bb" * 32

    canon_hex, canon_hash = _passing_header("00" * 32)
    stale_valid_hex, stale_valid_hash = _passing_header(prev_known)
    # second stale: valid self-PoW at a different encoded target
    stale_rej_hex, stale_rej_hash = _passing_header(prev_known, bits=OTHER_EASY_BITS)
    unknown_hex, unknown_hash = _passing_header(prev_unknown)

    # A header that does NOT meet difficulty is filtered out in Phase 1.
    fail_hex = None
    for nonce in range(10_000):
        hx = _make_header("dd" * 32, nonce)
        if not _meets(hx):
            fail_hex = hx
            break
    assert fail_hex is not None

    # The valid stale's btc_bits must equal the canonical nBits at height 500.
    canonical_bits = f"{REGTEST_BITS:08x}"

    rows = [
        # canonical (distinct output, written to the canonical artifact)
        {**_candidate(canon_hex, canon_hash, "00" * 32, "1000", "10")},
        # stale VALID: btc_bits matches canonical
        {**_candidate(stale_valid_hex, stale_valid_hash, prev_known, "9", "20")},
        # stale REJECTED: btc_bits mismatched below
        {**_candidate(stale_rej_hex, stale_rej_hash, prev_known, "9", "21")},
        # unknown
        {**_candidate(unknown_hex, unknown_hash, prev_unknown, "0", "30")},
        # PoW-failing row, must be filtered
        {**_candidate(fail_hex, _header_hash(fail_hex), "dd" * 32, "0", "99")},
    ]
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, rows)

    canon_500 = _canonical_hash(500)
    height_to_hash = {500: canon_500}
    headers = {
        canon_hash: {"height": 1000, "bits": "1a00ffff", "confirmations": 1},
        prev_known: {"height": 499, "bits": canonical_bits, "confirmations": 2},
        canon_500: {"height": 500, "bits": canonical_bits, "confirmations": 1},
    }
    rpc = FakeRpc(headers, height_to_hash)

    spec = _spec(tmp_path, in_path, out_path)
    summary = run_classifier(spec, rpc=rpc)

    assert summary["total"] == 5
    assert summary["btc_valid"] == 4  # fail_hex dropped
    assert summary["canonical"] == 1
    # The nBits-mismatched candidate is a foreign chain's header, not an
    # invalid Bitcoin block, so it routes to unknown rather than staying a
    # stale that failed.
    assert summary["stale"] == 1
    assert summary["unknown"] == 2
    assert summary["error_block"] == 0
    assert summary["valid"] == 1
    # The gate rejected one candidate and the routing moved it out of the stale
    # bucket; the total must still report it, or the run looks clean.
    assert summary["rejected"] == 1
    assert summary["rejected_stale"] == 0
    assert summary["rejected_error_block"] == 0
    assert summary["rejected_unknown"] == 1
    assert summary["validation_unknown"] == 0

    # Stale file: the surviving VALID stale only.
    with open(out_path, newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == output_columns("ixc_height")
        out_rows = list(reader)

    assert len(out_rows) == 1
    assert all(r["classification"] == "stale" for r in out_rows)
    heights = [int(r["btc_height"]) for r in out_rows]
    assert heights == sorted(heights)

    stale_rows = {r["btc_header_hash"]: r for r in out_rows}
    assert stale_rows[stale_valid_hash]["btc_height"] == "500"  # prev+1 override
    assert stale_rows[stale_valid_hash]["validation_status"] == "VALID"
    assert stale_rows[stale_valid_hash]["expected_nbits"] == canonical_bits
    assert (
        stale_rows[stale_valid_hash]["child_header_hex"] == rows[1]["child_header_hex"]
    )
    assert stale_rows[stale_valid_hash]["child_nbits"] == "1d00ffff"

    # Unknown file: the Phase 2 unknown plus the rerouted nBits mismatch.
    with open(summary["unknown_output_path"], newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == output_columns("ixc_height")
        unknown_rows = list(reader)
    assert len(unknown_rows) == 2
    by_hash = {r["btc_header_hash"]: r for r in unknown_rows}
    assert set(by_hash) == {unknown_hash, stale_rej_hash}
    assert all(r["classification"] == "unknown" for r in unknown_rows)
    # Indistinguishable from a Phase 2 unknown once rerouted.
    assert by_hash[stale_rej_hash]["validation_status"] == ""
    assert by_hash[unknown_hash]["child_header_hex"] == rows[3]["child_header_hex"]

    # Canonical artifact: canonical rows with Core's height authoritative.
    with open(summary["canonical_output_path"], newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == output_columns("ixc_height")
        canonical_rows = list(reader)
    assert len(canonical_rows) == 1
    assert canonical_rows[0]["btc_header_hash"] == canon_hash
    assert canonical_rows[0]["classification"] == "canonical"
    assert canonical_rows[0]["btc_height"] == "1000"
    assert canonical_rows[0]["child_header_hex"] == rows[0]["child_header_hex"]


def test_run_classifier_normalizes_decimal_bits_once(tmp_path):
    prev_known = "aa" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    row = _candidate(stale_hex, stale_hash, prev_known, "9", "20")
    row["btc_bits"] = str(int(row["btc_bits"], 16))

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])

    canonical_bits = f"{REGTEST_BITS:08x}"
    canonical_hash = _canonical_hash(500)
    rpc = FakeRpc(
        {
            prev_known: {
                "height": 499,
                "bits": canonical_bits,
                "confirmations": 2,
            },
            canonical_hash: {
                "height": 500,
                "bits": canonical_bits,
                "confirmations": 1,
            },
        },
        {500: canonical_hash},
    )

    summary = run_classifier(
        _spec(tmp_path, in_path, out_path),
        rpc=rpc,
        bits_source_is_decimal=True,
    )

    assert summary["valid"] == 1
    with open(out_path, newline="") as f:
        [classified] = list(csv.DictReader(f))
    assert classified["btc_bits"] == canonical_bits


def test_run_classifier_rejects_incomplete_child_header_bundle(tmp_path):
    header_hex, header_hash = _passing_header("00" * 32)
    row = _candidate(header_hex, header_hash, "00" * 32, "1000", "10")
    del row["child_nbits"]
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])

    with pytest.raises(
        ChildHeaderValidationError,
        match=rf"ixcoin classifier input row 2 .*{header_hash}.*incomplete",
    ):
        run_classifier(
            _spec(tmp_path, in_path, out_path),
            rpc=FakeRpc(
                {
                    header_hash: {
                        "height": 1000,
                        "bits": "1d00ffff",
                        "confirmations": 1,
                    }
                },
                {},
            ),
        )


def test_run_classifier_validates_parent_before_child_error_context(tmp_path):
    header_hex, header_hash = _passing_header("00" * 32)
    row = _candidate(header_hex, header_hash, "00" * 32, "1000", "10")
    row["btc_header_hash"] = "ff" * 32
    del row["child_nbits"]
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])

    with pytest.raises(
        ValueError,
        match="candidate row 2: btc_header_hash does not match btc_header_hex",
    ):
        run_classifier(
            _spec(tmp_path, in_path, out_path),
            rpc=FakeRpc({}, {}),
        )


def test_run_classifier_rejects_missing_historical_child_header_bundle(tmp_path):
    header_hex, header_hash = _passing_header("00" * 32)
    row = _candidate(header_hex, header_hash, "00" * 32, "1000", "10")
    for field in (
        "child_block_hash",
        "child_header_hex",
        "child_block_time",
        "child_nbits",
    ):
        row[field] = ""
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])

    with pytest.raises(
        ChildHeaderValidationError,
        match=rf"ixcoin classifier input row 2 .*{header_hash}.*incomplete",
    ):
        run_classifier(
            _spec(tmp_path, in_path, out_path),
            rpc=FakeRpc(
                {
                    header_hash: {
                        "height": 1000,
                        "bits": "1d00ffff",
                        "confirmations": 1,
                    }
                },
                {},
            ),
        )


def test_run_classifier_allows_source_native_partial_bundle_for_live_chain(tmp_path):
    header_hex, header_hash = _passing_header("00" * 32)
    row = _candidate(header_hex, header_hash, "00" * 32, "1000", "10")
    del row["child_header_hex"]
    del row["child_nbits"]
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])
    spec = ChainSpec(
        key="namecoin",
        display_name="Namecoin",
        height_column="ixc_height",
        chain_id=1,
        activation_height=1,
        attribution_mode="coinbase",
        input_csv=in_path,
        output_csv=out_path,
        validated_csv=tmp_path / "validated.csv",
    )

    summary = run_classifier(
        spec,
        rpc=FakeRpc(
            {
                header_hash: {
                    "height": 1000,
                    "bits": "1d00ffff",
                    "confirmations": 1,
                }
            },
            {},
        ),
    )

    with open(summary["canonical_output_path"], newline="") as handle:
        exported = next(csv.DictReader(handle))
    assert exported["child_block_hash"] == row["child_block_hash"]
    assert exported["child_block_time"] == row["child_block_time"]
    assert exported["child_header_hex"] == ""
    assert exported["child_nbits"] == ""


def test_run_classifier_nbits_gate_is_not_skippable(tmp_path):
    # Even with a single stale, the gate must run and annotate the row.
    prev_known = "aa" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    canonical_bits = f"{REGTEST_BITS:08x}"
    row = _candidate(stale_hex, stale_hash, prev_known, "9", "20")

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])

    headers = {
        prev_known: {"height": 499, "bits": canonical_bits, "confirmations": 2},
        _canonical_hash(500): {
            "height": 500,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FakeRpc(headers, {500: _canonical_hash(500)})
    spec = _spec(tmp_path, in_path, out_path)
    summary = run_classifier(spec, rpc=rpc)

    assert summary["stale"] == 1
    assert summary["valid"] == 1
    # getblockhash was issued by the gate (proves it ran).
    assert any(c["method"] == "getblockhash" for c in rpc.calls)


def test_run_classifier_labels_a_bip34_mismatch_as_an_error_block(tmp_path):
    """A full-PoW block whose coinbase height is wrong is invalid, not stale.

    This used to stay in the stale inventory carrying a REJECTED verdict,
    where only a hand-run sweep over the private archive would ever find it.
    The pass now labels it during the run, from the same bytes.
    """
    prev_known = "af" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    row = _candidate(
        stale_hex,
        stale_hash,
        prev_known,
        str(BIP34_HEIGHT + 1),
        "20",
    )
    row["coinbase_scriptsig_hex"] = (
        b"\x03" + (BIP34_HEIGHT + 1).to_bytes(3, "little") + b"pool"
    ).hex()
    canonical_bits = row["btc_bits"]

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])
    headers = {
        prev_known: {
            "height": BIP34_HEIGHT - 1,
            "bits": canonical_bits,
            "confirmations": 2,
        },
        _canonical_hash(BIP34_HEIGHT): {
            "height": BIP34_HEIGHT,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FakeRpc(headers, {BIP34_HEIGHT: _canonical_hash(BIP34_HEIGHT)})

    summary = run_classifier(_spec(tmp_path, in_path, out_path), rpc=rpc)

    assert summary["stale"] == 0
    assert summary["error_block"] == 1
    assert summary["valid"] == 0
    assert summary["rejected"] == 1
    assert summary["rejected_error_block"] == 1

    # Out of the stale inventory entirely, and never a published stale.
    with open(out_path, newline="") as f:
        assert list(csv.DictReader(f)) == []
    with open(summary["validated_output_path"], newline="") as f:
        assert list(csv.DictReader(f)) == []

    with open(summary["error_block_output_path"], newline="") as f:
        error_blocks = list(csv.DictReader(f))
    assert len(error_blocks) == 1
    assert error_blocks[0]["btc_header_hash"] == stale_hash
    assert error_blocks[0]["classification"] == "error_block"
    # The verdict that identified it is retained as the primary reason.
    assert error_blocks[0]["validation_status"] == (
        "REJECTED: BIP34 coinbase height mismatch "
        f"(got {BIP34_HEIGHT + 1}, expected {BIP34_HEIGHT})"
    )


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("btc_header_hash", "ff" * 32, "btc_header_hash does not match"),
        ("btc_prev_hash", "ee" * 32, "btc_prev_hash does not match"),
        ("btc_time", "1699999999", "btc_time does not match"),
        ("btc_bits", f"{OTHER_EASY_BITS:08x}", "btc_bits does not match"),
    ],
)
def test_run_classifier_rejects_header_metadata_mismatch(
    tmp_path, field, replacement, message
):
    header_hex, header_hash = _passing_header("aa" * 32)
    row = _candidate(header_hex, header_hash, "aa" * 32, "500", "1")
    row[field] = replacement
    in_path = tmp_path / f"{field}.csv"
    _write_input(in_path, [row])

    with pytest.raises(ValueError, match=message):
        run_classifier(
            _spec(tmp_path, in_path, tmp_path / "out.csv"),
            rpc=FakeRpc({}, {}),
        )


# ---------------------------------------------------------------------------
# normalize_bits_hex (D2b)
# ---------------------------------------------------------------------------


def test_normalize_bits_hex_decimal_source_converts():
    # Legacy bitcoin-vault decimal value -> canonical hex.
    assert normalize_bits_hex("386924253", source_is_decimal=True) == "170ffedd"
    assert int("170ffedd", 16) == 386924253


def test_normalize_bits_hex_all_digit_hex_passes_through_unchanged():
    # An 8-char all-digit string is HEX (e.g. devcoin 19548732); with
    # source_is_decimal False it must NOT be decimal-converted.
    assert normalize_bits_hex("19548732", source_is_decimal=False) == "19548732"


def test_normalize_bits_hex_lowercases_hex():
    assert normalize_bits_hex("1D00FFFF", source_is_decimal=False) == "1d00ffff"


def test_normalize_bits_hex_rejects_non_8_char_hex():
    import pytest

    with pytest.raises(ValueError):
        normalize_bits_hex(
            "386924253", source_is_decimal=False
        )  # 9 chars, would be decimal
    with pytest.raises(ValueError):
        normalize_bits_hex("zzzz", source_is_decimal=False)


# ---------------------------------------------------------------------------
# run_classifier keystone extensions: validated_csv, preflight, batch fallback
# ---------------------------------------------------------------------------


def test_run_classifier_writes_valid_only_validated_csv(tmp_path):
    # One VALID stale, one REJECTED stale, one unknown. The validated_csv must
    # contain ONLY the VALID stale; the full inventory keeps all three.
    prev_known = "aa" * 32
    prev_unknown = "bb" * 32
    canonical_bits = f"{REGTEST_BITS:08x}"

    stale_valid_hex, stale_valid_hash = _passing_header(prev_known)
    stale_rej_hex, stale_rej_hash = _passing_header(prev_known, bits=OTHER_EASY_BITS)
    unknown_hex, unknown_hash = _passing_header(prev_unknown)

    rows = [
        {**_candidate(stale_valid_hex, stale_valid_hash, prev_known, "9", "20")},
        {**_candidate(stale_rej_hex, stale_rej_hash, prev_known, "9", "21")},
        {**_candidate(unknown_hex, unknown_hash, prev_unknown, "0", "30")},
    ]
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, rows)
    headers = {
        prev_known: {"height": 499, "bits": canonical_bits, "confirmations": 2},
        _canonical_hash(500): {
            "height": 500,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FakeRpc(headers, {500: _canonical_hash(500)})
    spec = _spec(tmp_path, in_path, out_path)

    summary = run_classifier(spec, rpc=rpc)

    # validated_csv = VALID-only stale rows.
    with open(spec.validated_csv, newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == output_columns("ixc_height")
        validated = list(reader)
    assert len(validated) == 1
    assert validated[0]["btc_header_hash"] == stale_valid_hash
    assert validated[0]["validation_status"] == "VALID"
    assert summary["validated_output_path"] == str(spec.validated_csv)

    # Stale file holds the VALID stale only. The nBits-mismatched candidate is
    # a foreign chain's header rather than an invalid Bitcoin block, so it
    # joins the unknown row instead of lingering as a stale that failed.
    with open(out_path, newline="") as f:
        assert len(list(csv.DictReader(f))) == 1
    with open(summary["unknown_output_path"], newline="") as f:
        assert len(list(csv.DictReader(f))) == 2


def test_run_classifier_preflight_fails_on_unreachable_node(tmp_path):
    import pytest

    class DeadRpc(FakeRpc):
        def batch(self, calls):
            # getblockcount preflight returns no result (node unreachable).
            return [
                {"jsonrpc": "1.0", "id": c["id"], "result": None, "error": None}
                for c in calls
            ]

    row = _candidate(*_passing_header("aa" * 32), "aa" * 32, "9", "1")
    in_path = tmp_path / "in.csv"
    _write_input(in_path, [row])
    spec = _spec(tmp_path, in_path, tmp_path / "out.csv")

    with pytest.raises(RuntimeError, match="preflight"):
        run_classifier(spec, rpc=DeadRpc({}, {}))


def test_run_classifier_preserves_outputs_when_validation_is_unknown(tmp_path):
    prev_known = "aa" * 32
    stale_hex, stale_hash = _passing_header(prev_known)
    row = _candidate(stale_hex, stale_hash, prev_known, "9", "20")
    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])
    spec = _spec(tmp_path, in_path, out_path)
    spec.validated_csv.write_text("sentinel\n")

    # Classification can establish a canonical predecessor, but the later
    # canonical-at-height lookup is unavailable. Regeneration must abort before
    # replacing either the stale inventory or the committed VALID-only file.
    headers = {
        prev_known: {
            "height": 499,
            "bits": f"{REGTEST_BITS:08x}",
            "confirmations": 2,
        }
    }

    with pytest.raises(RuntimeError, match="validation is incomplete"):
        run_classifier(spec, rpc=FakeRpc(headers, {}))

    assert spec.validated_csv.read_text() == "sentinel\n"
    assert not out_path.exists()


def test_run_classifier_batch_fallback_retries_individually(tmp_path):
    # A transient failure on the first multi-call batch must be recovered by
    # retrying each candidate singly, not abort the run.
    prev_known = "aa" * 32
    prev_unknown = "bb" * 32
    canonical_bits = f"{REGTEST_BITS:08x}"
    stale_hex, stale_hash = _passing_header(prev_known)
    unknown_hex, unknown_hash = _passing_header(prev_unknown)

    rows = [
        {**_candidate(stale_hex, stale_hash, prev_known, "9", "20")},
        {**_candidate(unknown_hex, unknown_hash, prev_unknown, "0", "30")},
    ]

    class FlakyRpc(FakeRpc):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._raised = False

        def batch(self, calls):
            # Fail once on the first multi-call batch (Phase 2's batch of 2),
            # forcing the per-candidate fallback; later batches succeed.
            if len(calls) > 1 and not self._raised:
                self._raised = True
                raise RuntimeError("transient batch error")
            return super().batch(calls)

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, rows)
    headers = {
        prev_known: {"height": 499, "bits": canonical_bits, "confirmations": 2},
        _canonical_hash(500): {
            "height": 500,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FlakyRpc(headers, {500: _canonical_hash(500)})
    spec = _spec(tmp_path, in_path, out_path)

    summary = run_classifier(spec, rpc=rpc)

    assert rpc._raised  # the transient failure was exercised
    assert summary["stale"] == 1
    assert summary["unknown"] == 1
    assert summary["valid"] == 1


def test_run_classifier_does_not_write_partial_outputs(tmp_path):
    first_hex, first_hash = _passing_header("aa" * 32)
    second_hex, second_hash = _passing_header("bb" * 32)
    rows = [
        _candidate(first_hex, first_hash, "aa" * 32, "500", "1"),
        _candidate(second_hex, second_hash, "bb" * 32, "501", "2"),
    ]

    class IncompleteRpc(FakeRpc):
        def batch(self, calls):
            responses = super().batch(calls)
            if calls and calls[0]["method"] == "getblockheader":
                return responses[:-1]
            return responses

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, rows)

    with pytest.raises(ValueError, match="missing ids"):
        run_classifier(_spec(tmp_path, in_path, out_path), rpc=IncompleteRpc({}, {}))
    assert not out_path.exists()


# ---------------------------------------------------------------------------
# write_classifier_outputs: the shared bucket-split writer
# ---------------------------------------------------------------------------


def _cls_row(cls, height, status="", nbits=""):
    """Minimal classified row for the writer test."""
    return {
        "btc_height": str(height),
        "btc_header_hash": f"{height:064x}",
        "classification": cls,
        "validation_status": status,
        "expected_nbits": nbits,
        "ixc_height": str(height),
    }


def test_write_classifier_outputs_splits_by_bucket_and_validated(tmp_path):
    cols = output_columns("ixc_height")
    all_results = [
        _cls_row("canonical", 1000, status="UNKNOWN", nbits="1b0404cb"),
        _cls_row("stale", 500, status="VALID", nbits="1b0404cb"),
        _cls_row("stale", 501, status="REJECTED_NBITS"),
        _cls_row("unknown", 30, status="UNKNOWN", nbits="1b0404cb"),
        _cls_row("unknown", 20),
    ]
    paths = {
        k: tmp_path / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    counts = write_classifier_outputs(
        all_results,
        columns=cols,
        canonical_path=str(paths["canonical"]),
        stale_path=str(paths["stale"]),
        unknown_path=str(paths["unknown"]),
        validated_path=str(paths["validated"]),
        error_block_path=str(paths["error_block"]),
    )

    def read(p, expected_cols=cols):
        with open(p, newline="") as f:
            r = csv.DictReader(f)
            assert r.fieldnames == expected_cols
            return list(r)

    canon, stale, unknown, validated = (
        read(paths[k]) for k in ("canonical", "stale", "unknown", "validated")
    )
    # The four published buckets share one schema; only the error-block file
    # carries the rule set that justifies its claim.
    error_blocks = read(paths["error_block"], [*cols, "rules_violated"])
    assert error_blocks == []

    # Each file is bucket-pure (no commingling).
    assert [r["classification"] for r in canon] == ["canonical"]
    assert canon[0]["validation_status"] == ""
    assert canon[0]["expected_nbits"] == ""
    assert {r["classification"] for r in stale} == {"stale"}
    assert {r["classification"] for r in unknown} == {"unknown"}
    assert all(r["validation_status"] == "" for r in unknown)
    assert all(r["expected_nbits"] == "" for r in unknown)
    # stale file has NO canonical/unknown rows; unknown file has NO stale rows.
    assert all(r["classification"] == "stale" for r in stale)
    assert all(r["classification"] == "unknown" for r in unknown)
    # validated = the VALID stale subset only.
    assert len(validated) == 1
    assert validated[0]["btc_height"] == "500"
    assert validated[0]["validation_status"] == "VALID"
    # sorted by height ascending within each file.
    assert [int(r["btc_height"]) for r in unknown] == [20, 30]
    # returned counts.
    assert counts == {
        "canonical": 1,
        "stale": 2,
        "unknown": 2,
        "error_block": 0,
        "valid": 1,
        "rejected": 1,
        "rejected_stale": 1,
        "rejected_error_block": 0,
        "rejected_unknown": 0,
        "validation_unknown": 0,
    }


@pytest.mark.parametrize("classification", ["near", "sideways", "", None])
def test_write_classifier_outputs_rejects_unrecognised_classification(
    tmp_path, classification
):
    """An unbucketable row must abort the write, never be dropped silently.

    Dropping it would lose the row from all four files *and* from the returned
    counts, so a partial run would be indistinguishable from a complete one.
    """
    cols = output_columns("ixc_height")
    row = _cls_row("stale", 500, status="VALID")
    if classification is None:
        row.pop("classification")
    else:
        row["classification"] = classification
    paths = {
        k: tmp_path / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }

    with pytest.raises(ValueError, match="unrecognised classification"):
        write_classifier_outputs(
            [_cls_row("canonical", 1000), row],
            columns=cols,
            canonical_path=str(paths["canonical"]),
            stale_path=str(paths["stale"]),
            unknown_path=str(paths["unknown"]),
            validated_path=str(paths["validated"]),
            error_block_path=str(paths["error_block"]),
        )

    # Fails before any file is written, so a failed run leaves no partial output.
    assert not any(p.exists() for p in paths.values())


def test_write_classifier_outputs_writes_header_for_empty_bucket(tmp_path):
    cols = output_columns("ixc_height")
    paths = {
        k: tmp_path / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    write_classifier_outputs(
        [_cls_row("stale", 500, status="VALID")],
        columns=cols,
        canonical_path=str(paths["canonical"]),
        stale_path=str(paths["stale"]),
        unknown_path=str(paths["unknown"]),
        validated_path=str(paths["validated"]),
        error_block_path=str(paths["error_block"]),
    )
    # empty unknown file still has the header row, no data rows.
    with open(paths["unknown"], newline="") as f:
        r = csv.DictReader(f)
        assert r.fieldnames == cols
        assert list(r) == []


def test_run_classifier_routes_a_misplaced_stale_to_unknown(tmp_path):
    """A parent that is itself stale makes the row an unknown, not a failure.

    Phase 2 accepts any parent that resolves; the gate re-checks it and finds
    it has no confirmations, i.e. it is off the active chain. The row is then
    a fork continuation, which is what `unknown` means -- and only unknown
    rows are walked back to a stale root by the ancestry reconciliation, so
    leaving it labelled stale would strand it outside the descendant path.
    """
    prev_stale = "cd" * 32
    stale_hex, stale_hash = _passing_header(prev_stale)
    row = _candidate(stale_hex, stale_hash, prev_stale, str(BIP34_HEIGHT + 1), "20")
    row["coinbase_scriptsig_hex"] = (
        b"\x03" + (BIP34_HEIGHT + 1).to_bytes(3, "little") + b"pool"
    ).hex()
    canonical_bits = row["btc_bits"]

    in_path = tmp_path / "in.csv"
    out_path = tmp_path / "out.csv"
    _write_input(in_path, [row])
    headers = {
        # Resolves for Phase 2, but confirmations <= 0 means it is off the
        # active chain, so the gate rejects the placement.
        prev_stale: {
            "height": BIP34_HEIGHT,
            "bits": canonical_bits,
            "confirmations": -1,
        },
        _canonical_hash(BIP34_HEIGHT + 1): {
            "height": BIP34_HEIGHT + 1,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FakeRpc(headers, {BIP34_HEIGHT + 1: _canonical_hash(BIP34_HEIGHT + 1)})

    summary = run_classifier(_spec(tmp_path, in_path, out_path), rpc=rpc)

    assert summary["stale"] == 0
    assert summary["unknown"] == 1
    assert summary["rejected"] == 0

    with open(out_path, newline="") as f:
        assert list(csv.DictReader(f)) == []
    with open(summary["unknown_output_path"], newline="") as f:
        unknown = list(csv.DictReader(f))
    assert len(unknown) == 1
    assert unknown[0]["btc_header_hash"] == stale_hash
    # Indistinguishable from a Phase 2 unknown: the gate annotations are gone.
    assert unknown[0]["validation_status"] == ""
    assert unknown[0]["expected_nbits"] == ""


# ---------------------------------------------------------------------------
# route_rejected_stale_rows: the shared rejected-row routing
# ---------------------------------------------------------------------------


def _rejected_row(
    status,
    *,
    height=BIP34_HEIGHT,
    scriptsig_height=None,
    scriptsig=None,
    bits=REGTEST_BITS,
    expected_nbits=None,
) -> dict:
    """Rejected stale row at ``height``, by default with a clean coinbase.

    ``scriptsig_height`` is the height its coinbase commits to and defaults to
    the row's own, so passing a different value makes it a BIP34 violation.
    Passing ``scriptsig`` overrides the coinbase entirely (an empty one is
    unusable evidence, the way RSK's rows always are). ``expected_nbits`` is the
    canonical difficulty the nBits gate persisted for this height; it defaults
    to the row's own bits, that is, a header whose difficulty IS Bitcoin's here.
    """
    if scriptsig_height is None:
        scriptsig_height = height
    if scriptsig is None:
        scriptsig = (b"\x03" + scriptsig_height.to_bytes(3, "little") + b"pool").hex()
    bits_hex = f"{bits:08x}"
    return {
        "btc_height": str(height),
        "btc_header_hash": f"{height:064x}",
        "btc_header_hex": _make_header("00" * 32, 1, bits=bits),
        "btc_bits": bits_hex,
        "expected_nbits": bits_hex if expected_nbits is None else expected_nbits,
        "coinbase_scriptsig_hex": scriptsig,
        "classification": "stale",
        "validation_status": status,
    }


def test_route_rejected_stale_rows_splits_the_three_rejection_meanings():
    """The REJECTED prefix covers three situations; only one is a verdict.

    Read end to end this is what the routing exists for: a proven consensus
    violation leaves the stale inventory as an error block, a row that is not
    placeable on Bitcoin becomes unknown, and a rejection whose evidence cannot
    be re-derived stays exactly where it was rather than being guessed at.
    """
    violation = _rejected_row(
        "REJECTED: BIP34 coinbase height mismatch "
        f"(got {BIP34_HEIGHT + 1}, expected {BIP34_HEIGHT})",
        scriptsig_height=BIP34_HEIGHT + 1,
    )
    misplaced = _rejected_row(PLACEMENT_REJECTION)
    contaminated = _rejected_row(
        f"{NBITS_MISMATCH_PREFIX} (got 1d00ffff, expected 1b0404cb)"
    )
    # Rejected on the parent's median time past, which the gate did not retain
    # on the row, so no rule can be re-derived from the bytes alone.
    unusable = _rejected_row(
        "REJECTED: Bitcoin block time not after parent median time past",
        scriptsig="",
    )
    valid = _rejected_row("VALID")
    rows = [violation, misplaced, contaminated, unusable, valid]

    route_rejected_stale_rows(rows)

    assert violation["classification"] == "error_block"
    assert misplaced["classification"] == "unknown"
    assert contaminated["classification"] == "unknown"
    assert unusable["classification"] == "stale"
    assert valid["classification"] == "stale"
    # The verdict that identified each row is left intact for the writer.
    assert violation["validation_status"].startswith("REJECTED: BIP34")


def test_route_rejected_stale_rows_ranks_placement_and_contamination_first():
    """A broken rule only makes an error block once the row IS a Bitcoin block.

    Every row here breaks BIP34 in its own committed bytes and not one of them
    is an error block. Two are not Bitcoin blocks at this height at all, and the
    third was never shown to be one. Contamination is read off the persisted
    ``expected_nbits`` rather than the surviving verdict string, because the
    later header-context gate can overwrite an nBits REJECTED and erase the only
    trace of it in the status.

    The retarget row is the deliberate exception: its bits are the previous
    epoch's, which differs from the canonical value by definition, so the
    contamination branch would swallow the one nBits mismatch that really is a
    Bitcoin consensus violation.
    """
    epoch_start = 229_824  # a retarget boundary above BIP34_HEIGHT
    epoch_table = {epoch_start: OTHER_EASY_BITS, epoch_start - 2016: REGTEST_BITS}
    bip34_mismatch = (
        "REJECTED: BIP34 coinbase height mismatch "
        f"(got {BIP34_HEIGHT + 1}, expected {BIP34_HEIGHT})"
    )

    misplaced = _rejected_row(PLACEMENT_REJECTION, scriptsig_height=BIP34_HEIGHT + 1)
    contaminated = _rejected_row(
        bip34_mismatch,
        scriptsig_height=BIP34_HEIGHT + 1,
        expected_nbits=f"{OTHER_EASY_BITS:08x}",
    )
    unverified = _rejected_row(
        bip34_mismatch, scriptsig_height=BIP34_HEIGHT + 1, expected_nbits=""
    )
    unapplied_retarget = _rejected_row(
        f"{NBITS_MISMATCH_PREFIX} "
        f"(got {REGTEST_BITS:08x}, expected {OTHER_EASY_BITS:08x})",
        height=epoch_start,
        expected_nbits=f"{OTHER_EASY_BITS:08x}",
    )

    route_rejected_stale_rows(
        [misplaced, contaminated, unverified, unapplied_retarget],
        nbits_by_epoch=epoch_table,
    )

    # No active-chain parent, so the height the BIP34 rule was checked at was
    # never established.
    assert misplaced["classification"] == "unknown"
    # Another SHA-256 chain's header: calling it consensus-invalid would be a
    # claim about the wrong chain.
    assert contaminated["classification"] == "unknown"
    # No canonical nBits was ever recorded here, so nothing shows this header is
    # Bitcoin's at this height and it must not be promoted.
    assert unverified["classification"] == "stale"
    assert unapplied_retarget["classification"] == "error_block"


def test_route_rejected_stale_rows_denies_the_retarget_exception_to_a_share():
    """The retarget exception needs full PoW at the CANONICAL target.

    The rule and the contamination verdict are both read off the bits values,
    and Phase 1 only proved the header meets the target its own bits encode.
    Where the retarget RAISED difficulty those bits are the easier ones, so a
    header carrying them can clear its embedded target and still fall short of
    what Bitcoin required at that height. That is a share at Bitcoin
    difficulty, not a consensus-invalid Bitcoin block, and publishing it as an
    error block would assert proof of work it never did.
    """
    epoch_start = 229_824  # a retarget boundary above BIP34_HEIGHT
    # The new epoch's difficulty is far above the previous epoch's, so the
    # synthetic header's digest meets its embedded bits and nothing else.
    epoch_table = {epoch_start: 0x1D00FFFF, epoch_start - 2016: REGTEST_BITS}
    share = _rejected_row(
        f"{NBITS_MISMATCH_PREFIX} (got {REGTEST_BITS:08x}, expected 1d00ffff)",
        height=epoch_start,
        expected_nbits="1d00ffff",
    )

    route_rejected_stale_rows([share], nbits_by_epoch=epoch_table)

    assert share["classification"] == "unknown"


def test_an_error_block_publishes_the_rules_that_justified_it(tmp_path):
    """The error-block file records the evidence for its own claim.

    ``validation_status`` names the ONE gate that fired first, and here that is
    a generic nBits mismatch: it never says ``nbits_retarget_not_applied``, the
    rule the routing actually turned on, and it says nothing about the second
    rule the same bytes break. Publishing the row without the rule set would
    assert a consensus violation and withhold every reason for it.

    The column rides on the error-block bucket alone. Its four peers -- among
    them the committed ``*_validated_stales.csv`` loader input -- keep the
    caller's schema exactly.
    """
    epoch_start = 229_824  # a retarget boundary
    epoch_table = {epoch_start: OTHER_EASY_BITS, epoch_start - 2016: REGTEST_BITS}
    # Commits the correct BIP34 height (so that rule stays clean) while running
    # past Bitcoin's 100-byte coinbase scriptSig limit.
    oversized = (b"\x03" + epoch_start.to_bytes(3, "little") + b"p" * 97).hex()
    row = _rejected_row(
        f"{NBITS_MISMATCH_PREFIX} "
        f"(got {REGTEST_BITS:08x}, expected {OTHER_EASY_BITS:08x})",
        height=epoch_start,
        expected_nbits=f"{OTHER_EASY_BITS:08x}",
        scriptsig=oversized,
    )

    route_rejected_stale_rows([row], nbits_by_epoch=epoch_table)

    assert row["classification"] == "error_block"
    assert row["rules_violated"] == (
        "nbits_retarget_not_applied|coinbase_scriptsig_length_above_100"
    )
    assert "nbits_retarget_not_applied" not in row["validation_status"]

    cols = output_columns("ixc_height")
    paths = {
        k: tmp_path / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    write_classifier_outputs(
        [row],
        columns=cols,
        canonical_path=str(paths["canonical"]),
        stale_path=str(paths["stale"]),
        unknown_path=str(paths["unknown"]),
        validated_path=str(paths["validated"]),
        error_block_path=str(paths["error_block"]),
    )

    with open(paths["error_block"], newline="") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == [*cols, "rules_violated"]
        written = list(reader)
    assert [r["rules_violated"] for r in written] == [row["rules_violated"]]
    for peer in ("canonical", "stale", "unknown", "validated"):
        with open(paths[peer], newline="") as f:
            assert csv.DictReader(f).fieldnames == cols


def test_validated_output_excludes_exact_catalogue_key(tmp_path):
    """An externally catalogued parent cannot return through VALID output."""
    rows = [_cls_row("stale", 500, "VALID"), _cls_row("stale", 501, "VALID")]
    competing = dict(rows[0], btc_header_hash="ab" * 32)
    rows.append(competing)
    catalogue = tmp_path / "catalogue.csv"
    catalogue.write_text(
        f"height,hash,classification\n500,{rows[0]['btc_header_hash']},error_block\n"
    )
    paths = {
        k: str(tmp_path / f"{k}.csv")
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    counts = write_classifier_outputs(
        rows,
        columns=output_columns("ixc_height"),
        error_blocks_path=catalogue,
        **{f"{k}_path": p for k, p in paths.items()},
    )
    with open(paths["validated"], newline="") as handle:
        assert {r["btc_header_hash"] for r in csv.DictReader(handle)} == {
            rows[1]["btc_header_hash"],
            competing["btc_header_hash"],
        }
    with open(paths["stale"], newline="") as handle:
        assert len(list(csv.DictReader(handle))) == 3
    assert counts["valid"] == 2
    assert counts["stale"] == 3


def test_write_classifier_outputs_rejects_unknown_stale_validation(tmp_path):
    """Incomplete Phase-3 stale validation must fail closed before writing files."""
    cols = output_columns("ixc_height")
    paths = {
        k: tmp_path / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    with pytest.raises(RuntimeError, match="stale validation is incomplete"):
        write_classifier_outputs(
            [
                _cls_row("stale", 500, status="VALID"),
                _cls_row("stale", 501, status="UNKNOWN:parent_missing"),
            ],
            columns=cols,
            canonical_path=str(paths["canonical"]),
            stale_path=str(paths["stale"]),
            unknown_path=str(paths["unknown"]),
            validated_path=str(paths["validated"]),
            error_block_path=str(paths["error_block"]),
        )
    assert not any(p.exists() for p in paths.values())


RETAINED_LEGACY_OUTPUT_REPLAY_CASES = (
    (
        "syscoin",
        "SfYHFxiGv4mRtUfQVHxfMWknEt53Bjj286:13.10709468|OP_RETURN:0.0|OP_RETURN:0.0|OP_RETURN:0.0",
        "pkh(c825a1ecf2a6830c4401620c3a16f1995057c2ab):1310709468;6a*:0;6a*:0;6a*:0",
    ),
    (
        "terracoin",
        "134vPp664VcocqouZeuSMZaXfquFyRLfQG:15.70929643|1Kz5QaUPDtKrj5SqW5tFkn7WZh8LmQaQi4:1e-08|OP_RETURN:0.0",
        "pkh(16ae11e7b47ba05a3e495ce47f16b9ab95c35514):1570929643;pkh(d03da6fca390166d020be0e7c28ac8cc70f58403):1;6a*:0",
    ),
    (
        "bitcoin-vault",
        "1Eb8n6upkr43sD1madGzU47opu5Zb7wgLw:680313964|OP_RETURN:0",
        "1Eb8n6upkr43sD1madGzU47opu5Zb7wgLw:680313964;6a*:0",
    ),
)


def _load_output_validator():
    path = (
        Path(__file__).resolve().parents[1]
        / "scripts/analysis/validate_coinbase_outputs.py"
    )
    spec = importlib.util.spec_from_file_location(
        "validate_coinbase_outputs_for_btc_classify", path
    )
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _nth_passing_header(
    prev_display_hex: str, n: int = 1, bits: int = REGTEST_BITS
) -> tuple[str, str]:
    found = 0
    for nonce in range(10_000):
        hx = _make_header(prev_display_hex, nonce, bits=bits)
        if _meets(hx):
            found += 1
            if found == n:
                return hx, _header_hash(hx)
    raise AssertionError("insufficient passing headers found")


@pytest.mark.parametrize(
    ("chain", "legacy_cell", "expected_cell"),
    RETAINED_LEGACY_OUTPUT_REPLAY_CASES,
)
def test_run_classifier_normalizes_retained_legacy_coinbase_outputs_across_all_splits(
    tmp_path: Path,
    chain: str,
    legacy_cell: str,
    expected_cell: str,
) -> None:
    validator = _load_output_validator()
    base_spec = CHAIN_SPECS[chain]
    in_path = tmp_path / f"{chain}_in.csv"
    out_path = tmp_path / f"{chain}_stale_blocks.csv"
    val_path = tmp_path / f"{chain}_validated_stales.csv"
    all_valid_path = tmp_path / f"{chain}_btc_valid.csv"
    spec = replace(
        base_spec,
        input_csv=in_path,
        output_csv=out_path,
        validated_csv=val_path,
    )

    prev_known = "aa" * 32
    prev_unknown = "bb" * 32
    canon_hex, canon_hash = _nth_passing_header("01" * 32, 1)
    empty_canon_hex, empty_canon_hash = _nth_passing_header("02" * 32, 1)
    stale_hex, stale_hash = _nth_passing_header(prev_known, 1)
    err_hex, err_hash = _nth_passing_header(prev_known, 2)
    unk_hex, unk_hash = _nth_passing_header(prev_unknown, 1)
    near_hex = _make_header("cc" * 32, 0, bits=0x03000001)
    near_hash = _header_hash(near_hex)

    valid_scriptsig = (b"\x03" + BIP34_HEIGHT.to_bytes(3, "little") + b"pool").hex()
    bad_bip34_scriptsig = (
        b"\x03" + (BIP34_HEIGHT + 1).to_bytes(3, "little") + b"pool"
    ).hex()

    def build_row(
        hx: str,
        hh: str,
        prev: str,
        child_h: str,
        outputs: str,
        scriptsig: str = valid_scriptsig,
    ) -> dict[str, str]:
        row = _candidate(hx, hh, prev, "", child_h)
        row[spec.height_column] = row.pop("ixc_height")
        row["coinbase_outputs"] = outputs
        row["coinbase_scriptsig_hex"] = scriptsig
        if spec.bits_source_is_decimal:
            row["btc_bits"] = str(int(row["btc_bits"], 16))
        return row

    rows = [
        build_row(canon_hex, canon_hash, "01" * 32, "10", legacy_cell),
        build_row(empty_canon_hex, empty_canon_hash, "02" * 32, "11", ""),
        build_row(stale_hex, stale_hash, prev_known, "20", legacy_cell),
        build_row(
            err_hex,
            err_hash,
            prev_known,
            "21",
            legacy_cell,
            scriptsig=bad_bip34_scriptsig,
        ),
        build_row(unk_hex, unk_hash, prev_unknown, "30", legacy_cell),
        build_row(near_hex, near_hash, "cc" * 32, "40", legacy_cell),
    ]
    _write_input(in_path, rows)

    canonical_bits = f"{REGTEST_BITS:08x}"
    headers = {
        canon_hash: {"height": 1000, "bits": canonical_bits, "confirmations": 1},
        empty_canon_hash: {"height": 1001, "bits": canonical_bits, "confirmations": 1},
        prev_known: {
            "height": BIP34_HEIGHT - 1,
            "bits": canonical_bits,
            "confirmations": 2,
        },
        _canonical_hash(BIP34_HEIGHT): {
            "height": BIP34_HEIGHT,
            "bits": canonical_bits,
            "confirmations": 1,
        },
    }
    rpc = FakeRpc(headers, {BIP34_HEIGHT: _canonical_hash(BIP34_HEIGHT)})

    summary = run_classifier(
        spec,
        keep_near=True,
        all_valid=True,
        all_valid_path=str(all_valid_path),
        bits_source_is_decimal=spec.bits_source_is_decimal,
        rpc=rpc,
    )

    split_paths = {
        "canonical": Path(summary["canonical_output_path"]),
        "stale": Path(summary["output_path"]),
        "unknown": Path(summary["unknown_output_path"]),
        "validated": Path(summary["validated_output_path"]),
        "error_block": Path(summary["error_block_output_path"]),
        "near": Path(summary["near_output_path"]),
        "all_valid": all_valid_path,
    }
    for label, split_path in split_paths.items():
        with split_path.open(newline="") as handle:
            split_rows = list(csv.DictReader(handle))
        assert split_rows, f"{chain} {label} split unexpectedly empty"
        for split_row in split_rows:
            cell = split_row["coinbase_outputs"]
            if split_row["btc_header_hash"] == empty_canon_hash:
                assert cell == ""
            else:
                assert cell == expected_cell, f"{chain} {label} mismatch"
            assert validator.cell_problems(split_path, cell) == []


def test_write_classifier_outputs_normalizes_by_explicit_chain_and_validates_chain(
    tmp_path: Path,
) -> None:
    validator = _load_output_validator()
    for chain, legacy_cell, expected_cell in RETAINED_LEGACY_OUTPUT_REPLAY_CASES:
        spec = CHAIN_SPECS[chain]
        cols = output_columns(spec.height_column)

        def make_row(
            cls: str, height: int, outputs: str, status: str = ""
        ) -> dict[str, str]:
            return {
                "btc_height": str(height),
                "btc_header_hash": f"{height:064x}",
                "classification": cls,
                "validation_status": status,
                "expected_nbits": "1b0404cb" if status else "",
                "coinbase_outputs": outputs,
                spec.height_column: str(height),
                "rules_violated": "bip34" if cls == "error_block" else "",
            }

        chain_dir = tmp_path / chain
        paths = {
            k: chain_dir / f"{k}.csv"
            for k in ("canonical", "stale", "unknown", "validated", "error_block")
        }
        write_classifier_outputs(
            [
                make_row("canonical", 1000, legacy_cell),
                make_row("canonical", 1001, ""),
                make_row("stale", 500, legacy_cell, status="VALID"),
                make_row("unknown", 30, legacy_cell),
                make_row("error_block", 600, legacy_cell, status="REJECTED: BIP34"),
            ],
            columns=cols,
            canonical_path=str(paths["canonical"]),
            stale_path=str(paths["stale"]),
            unknown_path=str(paths["unknown"]),
            validated_path=str(paths["validated"]),
            error_block_path=str(paths["error_block"]),
            chain=chain,
        )
        for label, split_path in paths.items():
            with split_path.open(newline="") as handle:
                split_rows = list(csv.DictReader(handle))
            assert split_rows, f"{chain} {label} empty"
            for split_row in split_rows:
                cell = split_row["coinbase_outputs"]
                if split_row["btc_height"] == "1001":
                    assert cell == ""
                else:
                    assert cell == expected_cell
                assert validator.cell_problems(split_path, cell) == []

    bad_dir = tmp_path / "bad_chain"
    bad_paths = {
        k: bad_dir / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    with pytest.raises(ValueError, match="unknown chain"):
        write_classifier_outputs(
            [_cls_row("stale", 500, status="VALID")],
            columns=output_columns("ixc_height"),
            canonical_path=str(bad_paths["canonical"]),
            stale_path=str(bad_paths["stale"]),
            unknown_path=str(bad_paths["unknown"]),
            validated_path=str(bad_paths["validated"]),
            error_block_path=str(bad_paths["error_block"]),
            chain="not-a-chain",
        )
    assert not any(p.exists() for p in bad_paths.values())

    no_chain_dir = tmp_path / "no_chain"
    no_chain_paths = {
        k: no_chain_dir / f"{k}.csv"
        for k in ("canonical", "stale", "unknown", "validated", "error_block")
    }
    legacy_row = {
        **_cls_row("stale", 500, status="VALID"),
        "coinbase_outputs": RETAINED_LEGACY_OUTPUT_REPLAY_CASES[1][1],
    }
    with pytest.raises(ValueError, match="chain is required to normalize"):
        write_classifier_outputs(
            [legacy_row],
            columns=output_columns("ixc_height"),
            canonical_path=str(no_chain_paths["canonical"]),
            stale_path=str(no_chain_paths["stale"]),
            unknown_path=str(no_chain_paths["unknown"]),
            validated_path=str(no_chain_paths["validated"]),
            error_block_path=str(no_chain_paths["error_block"]),
        )
    assert not any(p.exists() for p in no_chain_paths.values())

    malformed_row = {
        **_cls_row("stale", 500, status="VALID"),
        "coinbase_outputs": "not-an-output",
    }
    with pytest.raises(ValueError, match="invalid coinbase_outputs"):
        write_classifier_outputs(
            [malformed_row],
            columns=output_columns("ixc_height"),
            canonical_path=str(no_chain_paths["canonical"]),
            stale_path=str(no_chain_paths["stale"]),
            unknown_path=str(no_chain_paths["unknown"]),
            validated_path=str(no_chain_paths["validated"]),
            error_block_path=str(no_chain_paths["error_block"]),
            chain="ixcoin",
        )
    assert not any(p.exists() for p in no_chain_paths.values())
