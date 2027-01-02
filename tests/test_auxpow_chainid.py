from __future__ import annotations

import hashlib
import sqlite3
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "reports"))
sys.path.insert(0, str(REPO_ROOT / "scripts" / "extract"))

from emit_auxpow_chainid_sidecar import main as sidecar_cli_wrapper_main  # noqa: E402
from extract_auxpow_from_blkdat import (  # noqa: E402
    CHAINS as BLKDAT_CHAINS,
    block_data_files,
    chain_scope_rejection,
    child_chain_id,
    parse_block,
    provisional_child_fields,
)
from stale_blocks_analysis.auxpow_chainid_sidecar import (  # noqa: E402
    CAUXPOW_PARSE_ERRORS,
    FIELDNAMES as SIDECAR_FIELDNAMES,
    SIDECAR_ADAPTERS,
    _deobfuscate,
    _new_stats as _new_sidecar_stats,
    build_arg_parser as build_sidecar_parser,
    decode_elastos_block_for_sidecar,
    decode_json_block_for_sidecar,
    decode_wire_block_for_sidecar,
    default_output_for_chain,
    emit_sidecar,
    infer_row,
    main as sidecar_main,
    parse_auxpow_tail_for_sidecar,
    resolve_rpc_credentials,
    write_sidecar_rows,
)

from stale_blocks_analysis.auxpow_chainid import (  # noqa: E402
    LEGACY_SINGLE_SLOT_UNVERIFIED,
    LEGACY_SINGLE_SLOT_VERIFIED,
    NON_POWER_OF_TWO_SIZE,
    ParentCommitment,
    SIZE_BRANCH_MISMATCH,
    SIZE_MATCHED,
    auxpow_lcg_index,
    candidate_chains_for_residue,
    commitment_from_embedded_scriptsig,
    commitment_size_status,
    fold_merkle_branch,
    hash_from_display_hex,
    hash_from_display_bytes,
    hash_from_header_bytes,
    hash_from_internal_bytes,
    hash_from_internal_hex,
    hash_to_display_hex,
    lcg_chain_id_residue,
    parent_commitment_for_proof,
    size_status_allows_inference,
)
from stale_blocks_analysis.auxpow_registry import get_chain  # noqa: E402
from stale_blocks_analysis.coinbase_markers import parse_auxpow_marker  # noqa: E402


BTC_800000_HEADER_HEX = (
    "00601d3455bb9fbd966b3ea2dc42d0c22722e4c0c1729fad172101000000000000000000"
    "55087fab0c8f3f89f8bcfd4df26c504d81b0a88e04907161838c0c53001af09135edbd"
    "64943805175e955e06"
)
BTC_800000_DISPLAY_HASH = (
    "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
)
BTC_800000_INTERNAL_HASH_HEX = (
    "54a02827d7a8b75601275a160279a3c5768de4c1c4a702000000000000000000"
)


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def test_hash_helpers_have_explicit_byte_order_for_btc_800000():
    raw_header = bytes.fromhex(BTC_800000_HEADER_HEX)
    expected_internal = bytes.fromhex(BTC_800000_INTERNAL_HASH_HEX)

    assert hash_from_header_bytes(raw_header) == expected_internal
    assert hash_from_display_hex(BTC_800000_DISPLAY_HASH) == expected_internal
    assert (
        hash_from_display_bytes(bytes.fromhex(BTC_800000_DISPLAY_HASH))
        == expected_internal
    )
    assert hash_from_internal_hex(BTC_800000_INTERNAL_HASH_HEX) == expected_internal
    assert hash_from_internal_bytes(expected_internal) == expected_internal
    assert hash_to_display_hex(expected_internal) == BTC_800000_DISPLAY_HASH

    # The display hash is not auto-detected as display-order by the internal
    # helper.  Callers must choose the convention explicitly.
    assert hash_from_internal_hex(BTC_800000_DISPLAY_HASH) != expected_internal


def test_blkdat_deobfuscation_round_trips_repeating_xor_key():
    raw = bytes(range(251)) * 3
    key = bytes.fromhex("7236e5a503d2dc27")

    encoded = _deobfuscate(raw, key)

    assert encoded != raw
    assert _deobfuscate(encoded, key) == raw


def test_blkdat_discovery_excludes_legacy_index_file(tmp_path: Path):
    expected = [tmp_path / "blk0001.dat", tmp_path / "blk0002.dat"]
    for path in [*expected, tmp_path / "blkindex.dat", tmp_path / "blocks.dat"]:
        path.touch()

    assert block_data_files(tmp_path) == expected


def test_ixcoin_blkdat_magic_matches_remote_archive_bytes():
    assert BLKDAT_CHAINS["ixcoin"]["magic"] == bytes.fromhex("f1bab6db")


def test_namecoin_blkdat_scope_enforces_consensus_chain_id():
    config = BLKDAT_CHAINS["namecoin"]
    namecoin_auxpow = (1 << 16) | 0x100 | 2

    assert config["magic"] == bytes.fromhex("f9beb4fe")
    assert config["auxpow_start"] == 19_200
    assert config["chain_id"] == 1
    assert config["enforce_chain_id"] is True
    assert chain_scope_rejection(namecoin_auxpow, config) is None
    assert chain_scope_rejection((2 << 16) | 0x100 | 2, config) == "chain_id_mismatch"


@pytest.mark.parametrize(
    ("chain", "magic", "auxpow_start", "chain_id", "auxpow_end"),
    [
        ("lyncoin", "52030e2f", 0, 0x0B0D, 260_499),
        ("sixeleven", "f9beb611", 19_200, 1, None),
    ],
)
def test_catalogued_chain_blkdat_parameters(
    chain: str,
    magic: str,
    auxpow_start: int,
    chain_id: int,
    auxpow_end: int | None,
):
    config = BLKDAT_CHAINS[chain]

    assert config["magic"] == bytes.fromhex(magic)
    assert config["auxpow_start"] == auxpow_start
    assert config["chain_id"] == chain_id
    assert config.get("auxpow_end") == auxpow_end
    assert config["enforce_chain_id"] is True


def test_catalogued_chain_version_scope_enforces_chain_id_and_flex_boundary():
    lyncoin = BLKDAT_CHAINS["lyncoin"]
    sixeleven = BLKDAT_CHAINS["sixeleven"]
    lyncoin_auxpow = (0x0B0D << 16) | 0x100 | 2
    lyncoin_flex = lyncoin_auxpow | 0x8000
    sixeleven_auxpow = (1 << 16) | 0x100 | 2

    assert child_chain_id(lyncoin_auxpow) == 0x0B0D
    assert chain_scope_rejection(lyncoin_auxpow, lyncoin) is None
    assert chain_scope_rejection(lyncoin_flex, lyncoin) == "excluded_version"
    assert chain_scope_rejection(sixeleven_auxpow, sixeleven) is None
    assert (
        chain_scope_rejection((2 << 16) | 0x100 | 2, sixeleven) == "chain_id_mismatch"
    )


def test_blkdat_child_hash_has_explicit_importer_compatible_byte_order():
    parsed = parse_block(bytes.fromhex(BTC_800000_HEADER_HEX))

    assert parsed is not None
    assert parsed["child_block_hash"] == BTC_800000_INTERNAL_HASH_HEX
    assert parsed["child_hash"] == BTC_800000_DISPLAY_HASH
    assert parsed["child_version"] == int.from_bytes(
        bytes.fromhex(BTC_800000_HEADER_HEX)[:4], "little", signed=True
    )

    provisional = provisional_child_fields(parsed)
    assert provisional == {
        "child_height": "",
        "child_block_hash": BTC_800000_INTERNAL_HASH_HEX,
        "child_block_hash_display": BTC_800000_DISPLAY_HASH,
        "child_header_hex": BTC_800000_HEADER_HEX,
        "child_version": parsed["child_version"],
        "child_chain_id": child_chain_id(parsed["child_version"]),
        "child_block_time": int.from_bytes(
            bytes.fromhex(BTC_800000_HEADER_HEX)[68:72], "little"
        ),
        "child_nbits": "17053894",
    }


def test_blast_blkdat_scope_accepts_both_consensus_chain_ids():
    blast = BLKDAT_CHAINS["blast"]
    launch = (0x1940 << 16) | 0x100 | 2
    rotated = (0x00A4 << 16) | 0x100 | 2

    assert blast["magic"] == bytes.fromhex("b3c4fda2")
    assert blast["auxpow_start"] == 1
    assert blast["chain_ids"] == (0x1940, 0x00A4)
    assert chain_scope_rejection(launch, blast) is None
    assert chain_scope_rejection(rotated, blast) is None
    assert chain_scope_rejection((0x00BA << 16) | 0x100 | 2, blast) == (
        "chain_id_mismatch"
    )


def test_census_join_uses_internal_order_hash_for_btc_800000():
    db = REPO_ROOT / "data" / "coinbase_mergemining_v1.db"
    if not db.exists():
        pytest.skip("coinbase_mergemining_v1.db not present")

    raw_header = bytes.fromhex(BTC_800000_HEADER_HEX)
    parent_internal = hash_from_header_bytes(raw_header)

    with sqlite3.connect(db) as conn:
        row = conn.execute(
            "SELECT block_hash FROM coinbase_mergemining_v1 WHERE block_height = 800000"
        ).fetchone()

    assert row is not None
    assert bytes(row[0]) == parent_internal


@pytest.mark.parametrize("branch_len", [0, 1, 2, 3, 4, 7, 8])
def test_lcg_residue_round_trips(branch_len: int):
    nonce = 0x9F909FF0
    chain_id = 1638
    index = auxpow_lcg_index(nonce, chain_id, branch_len)
    residue = lcg_chain_id_residue(nonce, index, branch_len)
    assert residue == chain_id % (1 << branch_len)


def test_lcg_candidate_lookup_is_residue_filter_only():
    nonce = 0
    branch_len = 4
    index = auxpow_lcg_index(nonce, 1, branch_len)
    residue = lcg_chain_id_residue(nonce, index, branch_len)
    candidates = candidate_chains_for_residue(residue, branch_len)
    assert "namecoin" in {chain.slug for chain in candidates}
    assert all(chain.chain_id % (1 << branch_len) == residue for chain in candidates)


def test_qbit_is_registered_and_reachable_by_residue():
    """Qbit's consensus slot must be verifiable through the shared registry.

    The parser enforces the same LCG slot rule, so chain ID 47 has to be a
    registry member or sidecar generation and census candidacy silently skip it.
    """
    chain = get_chain("qbit")
    assert chain is not None
    assert chain.chain_id == 47
    assert chain.slot_enforcement == "consensus"

    nonce = 0
    branch_len = 4
    index = auxpow_lcg_index(nonce, chain.chain_id, branch_len)
    residue = lcg_chain_id_residue(nonce, index, branch_len)
    candidates = candidate_chains_for_residue(residue, branch_len)
    assert "qbit" in {candidate.slug for candidate in candidates}


def test_commitment_size_statuses_gate_inference():
    assert commitment_size_status(0, 0) == LEGACY_SINGLE_SLOT_VERIFIED
    assert size_status_allows_inference(LEGACY_SINGLE_SLOT_VERIFIED)

    assert commitment_size_status(0, None) == LEGACY_SINGLE_SLOT_UNVERIFIED
    assert not size_status_allows_inference(LEGACY_SINGLE_SLOT_UNVERIFIED)

    assert commitment_size_status(4, 2) == SIZE_MATCHED
    assert size_status_allows_inference(SIZE_MATCHED)

    assert commitment_size_status(3, 2) == NON_POWER_OF_TWO_SIZE
    assert not size_status_allows_inference(NON_POWER_OF_TWO_SIZE)

    assert commitment_size_status(4, 1) == SIZE_BRANCH_MISMATCH
    assert not size_status_allows_inference(SIZE_BRANCH_MISMATCH)


def test_no_magic_embedded_coinbase_skips_inference():
    commitment = commitment_from_embedded_scriptsig(b"\x03abc/no-auxpow-here")
    assert commitment.source == "embedded_no_magic_unparsed"
    assert commitment.merkle_root is None
    assert commitment_size_status(commitment.merkle_size, 0) != SIZE_MATCHED


def test_embedded_auxpow_commitment_root_is_converted_to_internal_order():
    scriptsig = bytes.fromhex(
        "044b6d0b1a03c6de01522cfabe6d6d"
        "8d681259b58321d3fbe72bb4616301d1a0f6bec5562fe75fcbf0e0cf14f61c5a"
        "0100000000000000"
    )
    marker = parse_auxpow_marker(scriptsig)
    assert marker is not None

    commitment = commitment_from_embedded_scriptsig(scriptsig)

    assert commitment.merkle_root == marker.merkle_root[::-1]


def test_parent_commitment_prefers_census_over_embedded_marker():
    db = REPO_ROOT / "data" / "coinbase_mergemining_v1.db"
    if not db.exists():
        pytest.skip("coinbase_mergemining_v1.db not present")

    raw_header = bytes.fromhex(BTC_800000_HEADER_HEX)
    parent_internal = hash_from_header_bytes(raw_header)
    embedded = (
        b"\x03abc"
        + bytes.fromhex("fabe6d6d")
        + b"\x11" * 32
        + (1).to_bytes(4, "little")
        + (2).to_bytes(4, "little")
    )

    with sqlite3.connect(db) as conn:
        commitment = parent_commitment_for_proof(conn, parent_internal, embedded)

    # Height 800,000 has no AuxPoW marker in the census.  Because the parent is
    # canonical and present in the census, the embedded fallback is deliberately
    # not used.
    assert commitment.source == "census_no_auxpow"
    assert commitment.merkle_root is None


def test_parent_commitment_can_use_preloaded_census_mapping():
    raw_header = bytes.fromhex(BTC_800000_HEADER_HEX)
    parent_internal = hash_from_header_bytes(raw_header)
    expected = ParentCommitment(
        merkle_root=b"\x11" * 32,
        merkle_size=1,
        merkle_nonce=2,
        source="census",
    )

    commitment = parent_commitment_for_proof(
        {parent_internal: expected},
        parent_internal,
        b"\x03abc/no-auxpow-here",
    )

    assert commitment == expected


def test_merkle_folding_namecoin_single_slot_fixture():
    # First row in data/validated-stales/namecoin_validated_stales.csv.  The parent coinbase
    # scriptSig commits a single-slot AuxPoW tree.  The committed root is
    # serialized in display order and converted before merkle comparison.
    scriptsig = bytes.fromhex(
        "044b6d0b1a03c6de01522cfabe6d6d"
        "8d681259b58321d3fbe72bb4616301d1a0f6bec5562fe75fcbf0e0cf14f61c5a"
        "0100000000000000"
    )
    marker = parse_auxpow_marker(scriptsig)
    assert marker is not None
    assert marker.merkle_size == 1

    child_hash_internal = hash_from_display_bytes(marker.merkle_root)
    computed = fold_merkle_branch(child_hash_internal, [], 0)
    assert computed == hash_from_display_bytes(marker.merkle_root)


def test_merkle_folding_two_slot_branch_exercises_both_directions():
    leaf = bytes.fromhex("01" * 32)
    sibling = bytes.fromhex("02" * 32)

    assert fold_merkle_branch(leaf, [sibling], 0) == sha256d(leaf + sibling)
    assert fold_merkle_branch(leaf, [sibling], 1) == sha256d(sibling + leaf)


def test_merkle_folding_deeper_branch_matches_manual_tree_root():
    leaves = [bytes([i]) * 32 for i in range(1, 5)]
    left_root = sha256d(leaves[0] + leaves[1])
    right_root = sha256d(leaves[2] + leaves[3])
    root = sha256d(left_root + right_root)

    assert fold_merkle_branch(leaves[3], [leaves[2], left_root], 3) == root
    assert fold_merkle_branch(leaves[1], [leaves[0], right_root], 1) == root


def test_parse_auxpow_tail_for_sidecar_raises_typed_error_on_truncated_payload():
    with pytest.raises(CAUXPOW_PARSE_ERRORS):
        parse_auxpow_tail_for_sidecar(b"\x00" * 80)


def test_sidecar_cli_does_not_require_unshipped_census_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "emit_auxpow_chainid_sidecar.py",
            "--blocks-dir",
            str(tmp_path),
            "--output",
            str(tmp_path / "sidecar.csv"),
        ],
    )

    with pytest.raises(SystemExit, match=r"no blk\*\.dat files found"):
        sidecar_main()


def test_sidecar_chain_merkle_root_ok_is_empty_when_not_compared():
    auxpow = {
        "parent_header_raw": bytes.fromhex(BTC_800000_HEADER_HEX),
        "coinbase_tx": {
            "vin": [{"scriptsig": b"\x03abc/no-auxpow-here"}],
        },
        "chain_merkle_branch": [],
        "chain_index": 0,
    }

    row = infer_row(
        chain_slug="namecoin",
        child_header_raw=b"\x01" * 80,
        child_version=0x10100,
        auxpow=auxpow,
        census_conn=None,
    )

    assert row["commitment_source"] == "embedded_no_magic_unparsed"
    assert row["chain_merkle_root_ok"] == ""
    assert row["inference_status"] == "skip:embedded_no_magic_unparsed"


def _build_synthetic_coinbase_raw(scriptsig: bytes, pkscript: bytes = b"\x51") -> bytes:
    import struct as _struct

    return (
        _struct.pack("<i", 1)
        + b"\x01"
        + (b"\x00" * 32)
        + _struct.pack("<I", 0xFFFFFFFF)
        + bytes([len(scriptsig)])
        + scriptsig
        + _struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + _struct.pack("<Q", 50_0000_0000)
        + bytes([len(pkscript)])
        + pkscript
        + _struct.pack("<I", 0)
    )


def _build_synthetic_auxpow_tail(
    *,
    leaf_internal: bytes,
    chain_id: int,
    branch_len: int = 2,
    nonce: int = 0x12345678,
    parent_header_raw: bytes | None = None,
) -> tuple[bytes, int, bytes]:
    import struct as _struct

    siblings = [bytes([0xA0 + idx]) * 32 for idx in range(branch_len)]
    chain_index = auxpow_lcg_index(nonce, chain_id, branch_len)
    root_internal = fold_merkle_branch(leaf_internal, siblings, chain_index)
    root_display = bytes.fromhex(hash_to_display_hex(root_internal))
    merkle_size = 1 << branch_len
    scriptsig = (
        b"\x03\x01\x02\x03"
        + bytes.fromhex("fabe6d6d")
        + root_display
        + _struct.pack("<II", merkle_size, nonce)
    )
    cb_raw = _build_synthetic_coinbase_raw(
        scriptsig, bytes.fromhex("76a914" + "11" * 20 + "88ac")
    )
    parent_raw = (
        bytes.fromhex(BTC_800000_HEADER_HEX)
        if parent_header_raw is None
        else parent_header_raw
    )
    tail = (
        cb_raw
        + (b"\x00" * 32)
        + b"\x00"
        + _struct.pack("<i", 0)
        + bytes([len(siblings)])
        + b"".join(siblings)
        + _struct.pack("<i", chain_index)
        + parent_raw
    )
    return tail, chain_index, root_internal


def _build_child_header_raw(version: int, seed_byte: int = 0x22) -> bytes:
    import struct as _struct

    return (
        _struct.pack("<i", version)
        + (bytes([seed_byte]) * 32)
        + (bytes([seed_byte + 1]) * 32)
        + _struct.pack("<III", 1_700_000_000, 0x1D00FFFF, 42)
    )


@pytest.mark.parametrize(
    ("chain_key", "expected_slug", "chain_id", "valid_version", "non_sha256_version"),
    [
        (
            "myriadcoin",
            "myriadcoin-sha256d",
            90,
            (90 << 16) | 0x100 | (0 << 9) | 2,
            (90 << 16) | 0x100 | (1 << 9) | 2,
        ),
        (
            "argentum",
            "argentum-sha256d",
            1187,
            (1187 << 16) | 0x100 | (1 << 9) | 2,
            (1187 << 16) | 0x100 | (0 << 9) | 2,
        ),
        (
            "bitmark",
            "bitmark-sha256d",
            91,
            (91 << 16) | 0x100 | (1 << 9) | 2,
            (91 << 16) | 0x100 | (6 << 9) | 2,
        ),
    ],
)
def test_multi_algo_sidecar_adapters_gate_sha256d_before_leaf_hashing(
    chain_key: str,
    expected_slug: str,
    chain_id: int,
    valid_version: int,
    non_sha256_version: int,
) -> None:
    import struct as _struct

    adapter = SIDECAR_ADAPTERS[chain_key]
    stats = _new_sidecar_stats()

    # Non-SHA-256d block (including Bitmark Equihash variable-length payload whose
    # bytes past offset 4 are not an 80-byte pure header + CAuxPow) must be skipped
    # cleanly via the version gate without triggering a parse_error.
    non_sha_payload = _struct.pack("<i", non_sha256_version) + (b"\xff" * 17)
    assert (
        decode_wire_block_for_sidecar(
            adapter,
            non_sha_payload,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
        )
        is None
    )
    assert stats["skipped_non_sha256d"] == 1
    assert stats["parse_errors"] == 0

    child_hdr = _build_child_header_raw(valid_version)
    leaf = hash_from_header_bytes(child_hdr)
    tail, chain_index, root_internal = _build_synthetic_auxpow_tail(
        leaf_internal=leaf, chain_id=chain_id, branch_len=3
    )
    row = decode_wire_block_for_sidecar(
        adapter,
        child_hdr + tail,
        census_conn=None,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert row is not None
    assert row["chain_slug"] == expected_slug
    assert row["child_hash_internal_hex"] == leaf.hex()
    assert row["nChainIndex"] == chain_index
    assert row["computed_chain_merkle_root_internal_hex"] == root_internal.hex()
    assert row["chain_merkle_root_ok"] is True
    assert row["expected_index_ok"] is True
    assert row["inference_status"] == "inferred"
    assert expected_slug in str(row["candidate_chain_slugs"]).split(";")


def test_bitmark_enforces_strict_chain_id_after_sha256d_gate() -> None:
    adapter = SIDECAR_ADAPTERS["bitmark"]
    stats = _new_sidecar_stats()
    wrong_cid_version = (90 << 16) | 0x100 | (1 << 9) | 2
    child_hdr = _build_child_header_raw(wrong_cid_version)
    assert (
        decode_wire_block_for_sidecar(
            adapter,
            child_hdr + b"\x00" * 40,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
        )
        is None
    )
    assert stats["skipped_chain_id_mismatch"] == 1
    assert stats["parse_errors"] == 0


def test_fractal_sidecar_rpc_skips_indexer_proof_and_infers_auxpow(
    tmp_path: Path,
) -> None:
    child_ok = _build_child_header_raw((0x2024 << 16) | 0x100 | 4)
    leaf_ok = hash_from_header_bytes(child_ok)
    tail_ok, _, _ = _build_synthetic_auxpow_tail(
        leaf_internal=leaf_ok, chain_id=0x2024, branch_len=4
    )
    hash_ok = hash_to_display_hex(leaf_ok)

    # Fractal CIndexerProof uses chain ID 0x2026 with flag 0x100 and non-CAuxPow bytes.
    child_indexer = _build_child_header_raw((0x2026 << 16) | 0x100 | 4, seed_byte=0x33)
    hash_indexer = hash_to_display_hex(hash_from_header_bytes(child_indexer))

    class FakeFractalRpc:
        def batch(self, calls: list[dict]) -> list[dict]:
            replies = []
            for call in reversed(calls):
                method = call["method"]
                if method == "getblockhash":
                    h = call["params"][0]
                    res = hash_indexer if h == 1 else hash_ok
                elif method == "getblockheader":
                    bh, verbose, include_aux = call["params"]
                    assert verbose is False and include_aux is True
                    res = (
                        (child_indexer + b"\xde\xad\xbe\xef").hex()
                        if bh == hash_indexer
                        else (child_ok + tail_ok).hex()
                    )
                else:
                    raise AssertionError(f"unexpected method {method}")
                replies.append({"id": call["id"], "result": res, "error": None})
            return replies

    out_csv = tmp_path / "fractal_sidecar.csv"
    args = build_sidecar_parser().parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "1",
            "--end",
            "3",
            "--self-target-pow-only",
            "--output",
            str(out_csv),
        ]
    )
    assert emit_sidecar(args, rpc=FakeFractalRpc()) == 0
    import csv as _csv

    rows = list(_csv.DictReader(out_csv.open(encoding="utf-8")))
    assert len(rows) == 1
    assert list(rows[0].keys()) == SIDECAR_FIELDNAMES
    assert rows[0]["chain_slug"] == "fractal"
    assert rows[0]["chain_merkle_root_ok"] == "True"
    assert rows[0]["expected_index_ok"] == "True"
    assert rows[0]["inference_status"] == "inferred"


def test_emercoin_sidecar_filters_pos_and_decodes_json_auxpow() -> None:
    adapter = SIDECAR_ADAPTERS["emercoin"]
    stats = _new_sidecar_stats()

    pos_block = {"flags": "proof-of-stake", "version": (666 << 16) | 0x100 | 2}
    assert (
        decode_json_block_for_sidecar(
            adapter,
            pos_block,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
        )
        is None
    )
    assert stats["skipped_pos"] == 1

    child_version = (666 << 16) | 0x100 | 2
    child_hdr = _build_child_header_raw(child_version, seed_byte=0x44)
    leaf = hash_from_header_bytes(child_hdr)
    sibling_internal = b"\x77" * 32
    nonce = 0x55AA55AA
    idx = auxpow_lcg_index(nonce, 666, 1)
    root_internal = fold_merkle_branch(leaf, [sibling_internal], idx)
    scriptsig = (
        b"\x02\x01\x02"
        + bytes.fromhex("fabe6d6d")
        + bytes.fromhex(hash_to_display_hex(root_internal))
        + (2).to_bytes(4, "little")
        + nonce.to_bytes(4, "little")
    )

    pow_block = {
        "flags": "proof-of-work",
        "hash": hash_to_display_hex(leaf),
        "version": child_version,
        "previousblockhash": hash_to_display_hex(child_hdr[4:36]),
        "merkleroot": hash_to_display_hex(child_hdr[36:68]),
        "time": 1_700_000_000,
        "bits": "1d00ffff",
        "nonce": 42,
        "auxpow": {
            "chainmerklebranch": [hash_to_display_hex(sibling_internal)],
            "chainmerkleindex": idx,
            "parent_block": {
                "hash": BTC_800000_DISPLAY_HASH,
                "version": int.from_bytes(
                    bytes.fromhex(BTC_800000_HEADER_HEX)[:4], "little", signed=True
                ),
                "previousblockhash": hash_to_display_hex(
                    bytes.fromhex(BTC_800000_HEADER_HEX)[4:36]
                ),
                "merkleroot": hash_to_display_hex(
                    bytes.fromhex(BTC_800000_HEADER_HEX)[36:68]
                ),
                "time": int.from_bytes(
                    bytes.fromhex(BTC_800000_HEADER_HEX)[68:72], "little"
                ),
                "bits": f"{int.from_bytes(bytes.fromhex(BTC_800000_HEADER_HEX)[72:76], 'little'):08x}",
                "nonce": int.from_bytes(
                    bytes.fromhex(BTC_800000_HEADER_HEX)[76:80], "little"
                ),
            },
            "coinbasetx": {
                "vin": [{"coinbase": scriptsig.hex()}],
                "vout": [{"scriptPubKey": {"hex": "51"}}],
            },
        },
    }
    row = decode_json_block_for_sidecar(
        adapter,
        pow_block,
        census_conn=None,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert row is not None
    assert row["chain_slug"] == "emercoin"
    assert row["chain_merkle_root_ok"] is True
    assert row["expected_index_ok"] is True
    assert row["inference_status"] == "inferred"


def test_elastos_sidecar_authenticates_84_byte_base_header_and_display_leaf() -> None:
    import struct as _struct

    adapter = SIDECAR_ADAPTERS["elastos"]
    stats = _new_sidecar_stats()

    header80 = _build_child_header_raw(0, seed_byte=0x55)
    ela_height = 500_000
    base84 = header80 + _struct.pack("<I", ela_height)
    ela_internal = sha256d(base84)
    ela_display_hex = hash_to_display_hex(ela_internal)
    ela_merkle_leaf = bytes.fromhex(ela_display_hex)

    tail, idx, _ = _build_synthetic_auxpow_tail(
        leaf_internal=ela_merkle_leaf, chain_id=1224, branch_len=2
    )
    ela_block = {
        "hash": ela_display_hex,
        "height": ela_height,
        "version": 0,
        "previousblockhash": hash_to_display_hex(header80[4:36]),
        "merkleroot": hash_to_display_hex(header80[36:68]),
        "time": 1_700_000_000,
        "bits": 0x1D00FFFF,
        "nonce": 42,
        "auxpow": tail.hex(),
    }

    row = decode_elastos_block_for_sidecar(
        adapter,
        ela_block,
        census_conn=None,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert row is not None
    assert row["chain_slug"] == "elastos"
    assert row["child_hash_internal_hex"] == ela_internal.hex()
    assert row["child_hash_display_hex"] == ela_display_hex
    assert row["nChainIndex"] == idx
    assert row["chain_merkle_root_ok"] is True
    assert row["expected_index_ok"] is True
    assert row["inference_status"] == "inferred"


def test_bitcoin_vault_sidecar_skips_prefork_fake_auxpow_and_emits_valid_rows(
    tmp_path: Path,
) -> None:
    adapter = SIDECAR_ADAPTERS["bitcoin-vault"]
    child_hdr = _build_child_header_raw((0x0666 << 16) | 0x100 | 2, seed_byte=0x66)
    leaf = hash_from_header_bytes(child_hdr)
    child_display = hash_to_display_hex(leaf)
    tail, _, _ = _build_synthetic_auxpow_tail(
        leaf_internal=leaf, chain_id=1638, branch_len=2
    )

    # Verify prefork hash filter rejects fake-AuxPoW blocks when hash matches skip set.
    custom_adapter = adapter.__class__(
        **{
            **adapter.__dict__,
            "prefork_skip_hashes": frozenset({child_display}),
        }
    )
    stats = _new_sidecar_stats()
    assert (
        decode_wire_block_for_sidecar(
            custom_adapter,
            child_hdr + tail,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
        )
        is None
    )
    assert stats["skipped_prefork"] == 1

    raw_file = tmp_path / "btcv.jsonl"
    raw_file.write_text((child_hdr + tail).hex() + "\n", encoding="utf-8")
    out_csv = tmp_path / "btcv_sidecar.csv"
    assert (
        sidecar_main(
            [
                "--chain",
                "bitcoin-vault",
                "--raw-blocks-file",
                str(raw_file),
                "--output",
                str(out_csv),
            ]
        )
        == 0
    )
    import csv as _csv

    rows = list(_csv.DictReader(out_csv.open(encoding="utf-8")))
    assert len(rows) == 1
    assert rows[0]["chain_slug"] == "bitcoin-vault"
    assert rows[0]["expected_index_ok"] == "True"
    assert rows[0]["inference_status"] == "inferred"


@pytest.mark.parametrize(
    ("chain_key", "expected_slug", "chain_id"),
    [
        ("syscoin", "syscoin-chain2", 16),
        ("terracoin", "terracoin", 50),
        ("doichain", "doichain", 2),
        ("unobtanium", "unobtanium", 117),
        ("elcash", "elcash", 0x2137),
    ],
)
def test_eighty_byte_rpc_and_raw_adapters_preserve_census_precedence(
    chain_key: str,
    expected_slug: str,
    chain_id: int,
) -> None:
    adapter = SIDECAR_ADAPTERS[chain_key]
    child_hdr = _build_child_header_raw((chain_id << 16) | 0x100 | 2, seed_byte=0x31)
    leaf = hash_from_header_bytes(child_hdr)
    tail, idx, root_internal = _build_synthetic_auxpow_tail(
        leaf_internal=leaf, chain_id=chain_id, branch_len=3, nonce=0xCAFEBABE
    )
    parent_internal = hash_from_header_bytes(bytes.fromhex(BTC_800000_HEADER_HEX))
    census_map = {
        parent_internal: ParentCommitment(
            merkle_root=root_internal,
            merkle_size=8,
            merkle_nonce=0xCAFEBABE,
            source="census",
            auxpow_offset=14,
            census_height=800_000,
            census_block_time="2023-07-24T15:11:33Z",
        )
    }
    stats = _new_sidecar_stats()
    row = decode_wire_block_for_sidecar(
        adapter,
        child_hdr + tail,
        census_conn=census_map,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert row is not None
    assert row["chain_slug"] == expected_slug
    assert row["commitment_source"] == "census"
    assert row["commitment_census_height"] == 800_000
    assert row["nChainIndex"] == idx
    assert row["chain_merkle_root_ok"] is True
    assert row["expected_index_ok"] is True
    assert row["inference_status"] == "inferred"


def test_syscoin_sidecar_resolves_pre_nevm_and_bip9_post_nevm_mainnet_versions() -> (
    None
):
    adapter = SIDECAR_ADAPTERS["syscoin"]
    stats = _new_sidecar_stats()

    # Live pre-NEVM Syscoin chain-2 mainnet blocks stamp 0x10000104 (chain_id=4096 on syscoin-chain2).
    pre_hdr = _build_child_header_raw(0x10000104, seed_byte=0x41)
    pre_leaf = hash_from_header_bytes(pre_hdr)
    pre_tail, pre_idx, _ = _build_synthetic_auxpow_tail(
        leaf_internal=pre_leaf, chain_id=4096, branch_len=7
    )
    pre_row = decode_wire_block_for_sidecar(
        adapter,
        pre_hdr + pre_tail,
        census_conn=None,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert pre_row is not None
    assert pre_row["chain_slug"] == "syscoin-chain2"
    assert pre_row["nChainIndex"] == pre_idx
    assert pre_row["expected_index_ok"] is True
    assert pre_row["inference_status"] == "inferred"
    assert "syscoin-chain2" in str(pre_row["candidate_chain_slugs"]).split(";")
    assert "4096" in str(pre_row["candidate_chain_ids"]).split(";")

    # At branch_len=4 (modulus 16), 4096 and 16 share residue 0; syscoin-chain2 appears once.
    mod16_slugs = [c.slug for c in candidate_chains_for_residue(0, 4)]
    assert mod16_slugs.count("syscoin-chain2") == 1

    # Live post-NEVM Syscoin chain-2 mainnet blocks stamp 0x20100180 (BIP9 0x20000000 | chain_id=16 -> syscoin-chain2).
    post_hdr = _build_child_header_raw(0x20100180, seed_byte=0x42)
    post_leaf = hash_from_header_bytes(post_hdr)
    post_tail, post_idx, _ = _build_synthetic_auxpow_tail(
        leaf_internal=post_leaf, chain_id=16, branch_len=7
    )
    post_row = decode_wire_block_for_sidecar(
        adapter,
        post_hdr + post_tail,
        census_conn=None,
        btc_difficulty_only=True,
        stats=stats,
    )
    assert post_row is not None
    assert post_row["chain_slug"] == "syscoin-chain2"
    assert post_row["nChainIndex"] == post_idx
    assert post_row["expected_index_ok"] is True
    assert post_row["inference_status"] == "inferred"
    assert "syscoin-chain2" in str(post_row["candidate_chain_slugs"]).split(";")
    assert "16" in str(post_row["candidate_chain_ids"]).split(";")


def test_child_header_hash_mismatch_aborts_instead_of_counting_parse_error() -> None:
    from stale_blocks_analysis.auxpow_parse import ChildHeaderValidationError

    adapter = SIDECAR_ADAPTERS["terracoin"]
    stats = _new_sidecar_stats()
    child_hdr = _build_child_header_raw((50 << 16) | 0x100 | 2, seed_byte=0x51)
    leaf = hash_from_header_bytes(child_hdr)
    tail, _, _ = _build_synthetic_auxpow_tail(leaf_internal=leaf, chain_id=50)

    with pytest.raises(ChildHeaderValidationError):
        decode_wire_block_for_sidecar(
            adapter,
            child_hdr + tail,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
            expected_child_hash_display="00" * 32,
        )
    assert stats["parse_errors"] == 0


def test_emercoin_requires_explicit_pow_flag_and_rejects_wire_only_sources(
    tmp_path: Path,
) -> None:
    adapter = SIDECAR_ADAPTERS["emercoin"]
    stats = _new_sidecar_stats()
    missing_flags_block = {"version": (666 << 16) | 0x100 | 2, "auxpow": {}}
    assert (
        decode_json_block_for_sidecar(
            adapter,
            missing_flags_block,
            census_conn=None,
            btc_difficulty_only=False,
            stats=stats,
        )
        is None
    )
    assert stats["skipped_pos"] == 1

    with pytest.raises(SystemExit, match="--blocks-dir is not supported for emercoin"):
        sidecar_main(
            [
                "--chain",
                "emercoin",
                "--blocks-dir",
                str(tmp_path),
                "--output",
                str(tmp_path / "emc.csv"),
            ]
        )

    raw_hex_file = tmp_path / "emc.raw"
    raw_hex_file.write_text("00" * 80 + "\n", encoding="utf-8")
    with pytest.raises(
        SystemExit, match="raw-hex lines are not supported for emercoin"
    ):
        sidecar_main(
            [
                "--chain",
                "emercoin",
                "--raw-blocks-file",
                str(raw_hex_file),
                "--output",
                str(tmp_path / "emc.csv"),
            ]
        )


def test_resolve_rpc_credentials_defaults_cookie_and_env_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stale_blocks_analysis.rpc_env as rpc_env_mod

    env_file = tmp_path / ".env.rpc"
    env_file.write_text("XMY_RPC_PASS=from_dotenv\n", encoding="utf-8")
    monkeypatch.setattr(rpc_env_mod, "LOCAL_ENV_FILES", (env_file,))
    monkeypatch.setattr(rpc_env_mod, "_LOADED", False)
    for var in (
        "XMY_RPC_USER",
        "XMY_RPC_PASSWORD",
        "XMY_RPC_PASS",
        "XMY_RPC_COOKIE",
        "XMY_RPC_COOKIEFILE",
        "SYSCOIN_RPC_USER",
        "SYSCOIN_RPC_PASSWORD",
        "SYSCOIN_RPC_PASS",
        "SYSCOIN_RPC_COOKIE",
        "SYSCOIN_RPC_COOKIEFILE",
    ):
        monkeypatch.delenv(var, raising=False)

    parser = build_sidecar_parser()
    xmy_adapter = SIDECAR_ADAPTERS["myriadcoin"]
    args = parser.parse_args(["--chain", "myriadcoin", "--rpc-url", "default"])
    assert resolve_rpc_credentials(xmy_adapter, args) == ("myriadcoin", "from_dotenv")

    # --rpc-pass alone inherits adapter.default_rpc_user when defined, and fails closed otherwise.
    cli_pass_args = parser.parse_args(
        ["--chain", "myriadcoin", "--rpc-url", "default", "--rpc-pass", "cli_secret"]
    )
    assert resolve_rpc_credentials(xmy_adapter, cli_pass_args) == (
        "myriadcoin",
        "cli_secret",
    )

    sys_adapter = SIDECAR_ADAPTERS["syscoin"]
    sys_pass_only = parser.parse_args(
        ["--chain", "syscoin", "--rpc-url", "default", "--rpc-pass", "orphan_secret"]
    )
    with pytest.raises(SystemExit, match="--rpc-pass requires --rpc-user"):
        resolve_rpc_credentials(sys_adapter, sys_pass_only)

    # Missing or malformed cookie path via env or CLI fails closed.
    monkeypatch.setenv("SYSCOIN_RPC_COOKIE", str(tmp_path / "missing.cookie"))
    sys_env_args = parser.parse_args(["--chain", "syscoin", "--rpc-url", "default"])
    with pytest.raises(SystemExit):
        resolve_rpc_credentials(sys_adapter, sys_env_args)

    bad_cookie = tmp_path / "bad.cookie"
    bad_cookie.write_text("malformed_without_colon\n", encoding="utf-8")
    monkeypatch.setenv("SYSCOIN_RPC_COOKIE", str(bad_cookie))
    with pytest.raises(SystemExit, match="must contain user:password"):
        resolve_rpc_credentials(sys_adapter, sys_env_args)

    good_cookie = tmp_path / "good.cookie"
    good_cookie.write_text("__cookie__:secret_token\n", encoding="utf-8")
    monkeypatch.setenv("SYSCOIN_RPC_COOKIE", str(good_cookie))
    assert resolve_rpc_credentials(sys_adapter, sys_env_args) == (
        "__cookie__",
        "secret_token",
    )


def test_rpc_batch_fallback_and_resume_recover_failed_heights_without_gaps(
    tmp_path: Path,
) -> None:
    import csv as _csv
    import json as _json

    blocks_by_height: dict[int, tuple[str, str]] = {}
    for idx, height in enumerate((10, 11, 12)):
        hdr = _build_child_header_raw((0x2024 << 16) | 0x100 | 4, seed_byte=0x70 + idx)
        leaf = hash_from_header_bytes(hdr)
        tail, _, _ = _build_synthetic_auxpow_tail(
            leaf_internal=leaf, chain_id=0x2024, branch_len=2
        )
        blocks_by_height[height] = (hash_to_display_hex(leaf), (hdr + tail).hex())

    class FlakyFractalRpc:
        def __init__(self) -> None:
            self.fail_height_11 = True

        def batch(self, calls: list[dict]) -> list[dict]:
            if len(calls) > 1:
                raise RuntimeError("simulated oversized batch failure")
            call = calls[0]
            method = call["method"]
            if method == "getblockhash":
                h = int(call["params"][0])
                if h == 11 and self.fail_height_11:
                    raise RuntimeError("transient outage at height 11")
                return [
                    {"id": call["id"], "result": blocks_by_height[h][0], "error": None}
                ]
            if method == "getblockheader":
                bh = call["params"][0]
                for h, (expected_bh, raw_hex) in blocks_by_height.items():
                    if expected_bh == bh:
                        return [{"id": call["id"], "result": raw_hex, "error": None}]
            raise AssertionError(f"unexpected call {call}")

    rpc = FlakyFractalRpc()
    out_csv = tmp_path / "fractal_resume.csv"
    args = build_sidecar_parser().parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "10",
            "--end",
            "13",
            "--batch-size",
            "3",
            "--resume",
            "--output",
            str(out_csv),
        ]
    )

    # First run falls back from batch-of-3 to single-height calls, writes h=10 and h=12,
    # records h=11 in failed_heights, and returns exit code 1 because fetch_errors == 1.
    assert emit_sidecar(args, rpc=rpc) == 1
    rows_first = list(_csv.DictReader(out_csv.open(encoding="utf-8")))
    assert [r["child_hash_display_hex"] for r in rows_first] == [
        blocks_by_height[10][0],
        blocks_by_height[12][0],
    ]
    ckpt_path = tmp_path / "fractal_resume.csv.resume.json"
    ckpt = _json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert ckpt == {
        "chain": "fractal",
        "start_height": 10,
        "btc_difficulty_only": False,
        "census_db": None,
        "next_height": 13,
        "failed_heights": [11],
        "csv_bytes": out_csv.stat().st_size,
    }

    # Refused partial non-resume scan does not create output_path or report 'Wrote ... rows'.
    refused_csv = tmp_path / "fractal_refused.csv"
    non_resume_flaky = build_sidecar_parser().parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "10",
            "--end",
            "13",
            "--batch-size",
            "3",
            "--output",
            str(refused_csv),
        ]
    )
    assert emit_sidecar(non_resume_flaky, rpc=rpc) == 1
    assert not refused_csv.exists()

    # Second run with --resume retries failed height 11 without duplicating 10 or 12,
    # clears failed_heights, and returns 0.
    rpc.fail_height_11 = False
    assert emit_sidecar(args, rpc=rpc) == 0
    rows_second = list(_csv.DictReader(out_csv.open(encoding="utf-8")))
    assert len(rows_second) == 3
    assert {r["child_hash_display_hex"] for r in rows_second} == {
        blocks_by_height[10][0],
        blocks_by_height[11][0],
        blocks_by_height[12][0],
    }
    ckpt_after = _json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert ckpt_after == {
        "chain": "fractal",
        "start_height": 10,
        "btc_difficulty_only": False,
        "census_db": None,
        "next_height": 13,
        "failed_heights": [],
        "csv_bytes": out_csv.stat().st_size,
    }


def test_resume_checkpoint_survives_interruption_truncates_tail_and_rejects_mismatches(
    tmp_path: Path,
) -> None:
    import csv as _csv
    import json as _json

    blocks_by_height: dict[int, tuple[str, str]] = {}
    for idx, height in enumerate((20, 21, 22)):
        hdr = _build_child_header_raw((0x2024 << 16) | 0x100 | 4, seed_byte=0x80 + idx)
        leaf = hash_from_header_bytes(hdr)
        tail, _, _ = _build_synthetic_auxpow_tail(
            leaf_internal=leaf, chain_id=0x2024, branch_len=2
        )
        blocks_by_height[height] = (hash_to_display_hex(leaf), (hdr + tail).hex())

    class InterruptingRpc:
        def __init__(self) -> None:
            self.interrupt_at_21 = True

        def batch(self, calls: list[dict]) -> list[dict]:
            assert len(calls) == 1
            call = calls[0]
            if call["method"] == "getblockhash":
                h = int(call["params"][0])
                if h == 21 and self.interrupt_at_21:
                    raise KeyboardInterrupt("simulated Ctrl-C at height 21")
                return [
                    {"id": call["id"], "result": blocks_by_height[h][0], "error": None}
                ]
            if call["method"] == "getblockheader":
                bh = call["params"][0]
                for expected_bh, raw_hex in blocks_by_height.values():
                    if expected_bh == bh:
                        return [{"id": call["id"], "result": raw_hex, "error": None}]
            raise AssertionError(f"unexpected call {call}")

    rpc = InterruptingRpc()
    out_csv = tmp_path / "interrupted.csv"
    ckpt_path = tmp_path / "interrupted.csv.resume.json"
    parser = build_sidecar_parser()
    resume_args = parser.parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "20",
            "--end",
            "23",
            "--batch-size",
            "1",
            "--resume",
            "--output",
            str(out_csv),
        ]
    )

    with pytest.raises(KeyboardInterrupt):
        emit_sidecar(resume_args, rpc=rpc)

    # Checkpoint was flushed in finally after h=20 completed (< 100 items).
    ckpt = _json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert ckpt["next_height"] == 21
    assert ckpt["csv_bytes"] == out_csv.stat().st_size

    # Simulate uncheckpointed trailing bytes left by a mid-write SIGKILL:
    # resume must truncate back to csv_bytes before appending h=21..22.
    with out_csv.open("ab") as fh:
        fh.write(b"uncheckpointed,partial,row\n")
    assert out_csv.stat().st_size > ckpt["csv_bytes"]

    # Changing --start must be rejected fail-closed.
    wrong_start_args = parser.parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "19",
            "--end",
            "23",
            "--batch-size",
            "1",
            "--resume",
            "--output",
            str(out_csv),
        ]
    )
    with pytest.raises(SystemExit, match="checkpoint start_height"):
        emit_sidecar(wrong_start_args, rpc=rpc)

    # Toggling --self-target-pow-only on resume must also fail closed.
    wrong_filter_args = parser.parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "20",
            "--end",
            "23",
            "--batch-size",
            "1",
            "--self-target-pow-only",
            "--resume",
            "--output",
            str(out_csv),
        ]
    )
    with pytest.raises(SystemExit, match="checkpoint btc_difficulty_only"):
        emit_sidecar(wrong_filter_args, rpc=rpc)

    # --blockbook-url is rejected for non-bitcoin-vault chains.
    bad_bb_args = parser.parse_args(
        [
            "--chain",
            "emercoin",
            "--blockbook-url",
            "https://example.invalid",
            "--output",
            str(tmp_path / "emc_bb.csv"),
        ]
    )
    with pytest.raises(
        SystemExit, match="--blockbook-url is supported only for bitcoin-vault"
    ):
        emit_sidecar(bad_bb_args)

    assert default_output_for_chain("namecoin").name == (
        "namecoin_auxpow_chainid_sidecar.csv"
    )
    assert default_output_for_chain("fractal").name == (
        "fractal_auxpow_chainid_sidecar.csv"
    )
    assert default_output_for_chain("btcv").name == (
        "bitcoin-vault_auxpow_chainid_sidecar.csv"
    )

    # Mid-writerow KeyboardInterrupt must roll back the partial row and retain
    # the last completed (csv_bytes, next_height) pair rather than advancing bytes alone.
    class _InterruptMidWrite:
        def __str__(self) -> str:
            raise KeyboardInterrupt("interrupted during writerow")

    midwrite_csv = tmp_path / "midwrite.csv"
    midwrite_ckpt = tmp_path / "midwrite.csv.resume.json"
    good_row = {col: "ok" for col in SIDECAR_FIELDNAMES}
    bad_row = {col: "ok" for col in SIDECAR_FIELDNAMES}
    bad_row["inference_status"] = _InterruptMidWrite()
    stats = _new_sidecar_stats()
    with pytest.raises(KeyboardInterrupt):
        write_sidecar_rows(
            midwrite_csv,
            [
                (good_row, "h=100", 100, False),
                (bad_row, "h=101", 101, False),
            ],
            stats=stats,
            chain_key="fractal",
            resume=True,
            base_start=100,
            initial_next_height=100,
        )
    saved = _json.loads(midwrite_ckpt.read_text(encoding="utf-8"))
    assert saved["next_height"] == 101
    assert saved["csv_bytes"] == midwrite_csv.stat().st_size
    assert len(list(_csv.DictReader(midwrite_csv.open(encoding="utf-8")))) == 1

    # Resuming with matching args truncates the uncheckpointed tail and finishes without duplicates.
    rpc.interrupt_at_21 = False
    assert emit_sidecar(resume_args, rpc=rpc) == 0
    rows = list(_csv.DictReader(out_csv.open(encoding="utf-8")))
    assert [r["child_hash_display_hex"] for r in rows] == [
        blocks_by_height[20][0],
        blocks_by_height[21][0],
        blocks_by_height[22][0],
    ]

    # A non-resume atomic replacement removes any stale .resume.json checkpoint,
    # and a subsequent --resume on a checkpoint-less non-empty CSV fails closed.
    non_resume_args = parser.parse_args(
        [
            "--chain",
            "fractal",
            "--rpc-url",
            "http://127.0.0.1:18332",
            "--start",
            "20",
            "--end",
            "23",
            "--batch-size",
            "1",
            "--output",
            str(out_csv),
        ]
    )
    assert emit_sidecar(non_resume_args, rpc=rpc) == 0
    assert not ckpt_path.exists()
    with pytest.raises(SystemExit, match="non-empty CSV has no checkpoint"):
        emit_sidecar(resume_args, rpc=rpc)

    # Fresh --resume must persist the initial header checkpoint BEFORE consuming
    # the row iterator, so SIGKILL/OOM during the first batch remains resumable.
    first_batch_csv = tmp_path / "first_batch_sigkill.csv"
    first_batch_ckpt = tmp_path / "first_batch_sigkill.csv.resume.json"
    observed_before_first_item: dict[str, object] = {}

    def _rows_checking_initial_ckpt():
        observed_before_first_item["ckpt_exists"] = first_batch_ckpt.is_file()
        observed_before_first_item["ckpt_data"] = _json.loads(
            first_batch_ckpt.read_text(encoding="utf-8")
        )
        observed_before_first_item["csv_size"] = first_batch_csv.stat().st_size
        if False:  # pragma: no cover
            yield

    write_sidecar_rows(
        first_batch_csv,
        _rows_checking_initial_ckpt(),
        stats=_new_sidecar_stats(),
        chain_key="fractal",
        resume=True,
        base_start=50,
        initial_next_height=50,
    )
    assert observed_before_first_item["ckpt_exists"] is True
    assert observed_before_first_item["ckpt_data"] == {
        "chain": "fractal",
        "start_height": 50,
        "btc_difficulty_only": False,
        "census_db": None,
        "next_height": 50,
        "failed_heights": [],
        "csv_bytes": observed_before_first_item["csv_size"],
    }
    assert sidecar_cli_wrapper_main is sidecar_main


def test_sidecar_and_btcv_extractor_import_without_requests_or_dotenv() -> None:
    import subprocess

    code = """
import importlib.abc
import sys

class _BlockThirdParty(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname.split(".")[0] in {"requests", "dotenv"}:
            raise ModuleNotFoundError(f"blocked optional dependency: {fullname}")
        return None

sys.meta_path.insert(0, _BlockThirdParty())
sys.path.insert(0, "src")
sys.path.insert(0, "scripts/extract")
sys.path.insert(0, "scripts/reports")

import stale_blocks_analysis.auxpow_chainid_sidecar  # noqa: F401
import extract_bitcoin_vault_auxpow  # noqa: F401
import extract_auxpow_from_blkdat  # noqa: F401
import emit_auxpow_chainid_sidecar  # noqa: F401
"""
    res = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
