"""Shared child-side AuxPoW chain-ID sidecar acquisition, decoding, and inference.

Supports ``blk*.dat`` archives, child-chain JSON-RPC nodes, Blockbook REST
archives, and raw-hex/JSONL block dumps across all catalogued SHA-256d and
multi-algo AuxPoW chains, with crash-consistent ``--resume`` checkpointing.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sqlite3
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Generator, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .auxpow_chainid import (
    ParentCommitment,
    auxpow_lcg_index,
    candidate_chains_for_residue,
    commitment_size_status,
    fold_merkle_branch,
    hash_from_display_bytes,
    hash_from_display_hex,
    hash_from_header_bytes,
    hash_to_display_hex,
    lcg_chain_id_residue,
    parent_commitment_for_proof,
    size_status_allows_inference,
)
from .auxpow_parse import (
    VERSION_AUXPOW,
    ChildHeaderValidationError,
    hash_meets_btc_difficulty,
    parse_child_header,
    parse_parent_header,
    read_auxpow,
    serialize_block_header,
)
from .auxpow_registry import get_chain
from .bitcoin_binary import sha256d
from .child_rpc import RpcClient
from .config import PROJECT_ROOT
from .extract_driver import validate_append_schema
from .rpc_env import load_local_rpc_env, rpc_auth_from_env

# ---------------------------------------------------------------------------
# Shared blk*.dat framing and Bitcoin Vault Blockbook primitives
# ---------------------------------------------------------------------------

BLKDAT_CHAINS: dict[str, dict[str, object]] = {
    "i0coin": {
        "magic": bytes([0xF1, 0xB2, 0xB3, 0xD4]),
        "auxpow_start": 160_000,
        "chain_id": 2,
        "name": "i0coin",
    },
    "ixcoin": {
        "magic": bytes([0xF1, 0xBA, 0xB6, 0xDB]),
        "auxpow_start": 45_001,
        "chain_id": 3,
        "name": "ixcoin",
    },
    "devcoin": {
        "magic": bytes([0xC0, 0xDB, 0xF1, 0xFD]),
        "auxpow_start": 25_000,
        "chain_id": 4,
        "name": "Devcoin",
    },
    "namecoin": {
        "magic": bytes([0xF9, 0xBE, 0xB4, 0xFE]),
        "auxpow_start": 19_200,
        "chain_id": 1,
        "name": "Namecoin",
        "enforce_chain_id": True,
    },
    "coiledcoin": {
        "magic": bytes([0x92, 0xD5, 0xA8, 0x8C]),
        "auxpow_start": 0,
        "chain_id": 16,
        "name": "CoiledCoin",
    },
    "lyncoin": {
        "magic": bytes.fromhex("52030e2f"),
        "auxpow_start": 0,
        "auxpow_end": 260_499,
        "chain_id": 0x0B0D,
        "name": "Lyncoin",
        "enforce_chain_id": True,
        "excluded_version_mask": 0x8000,
    },
    "sixeleven": {
        "magic": bytes.fromhex("f9beb611"),
        "auxpow_start": 19_200,
        "chain_id": 1,
        "name": "SixEleven",
        "enforce_chain_id": True,
    },
    "doichain": {
        "magic": bytes.fromhex("f8b2b2ff"),
        "auxpow_start": 1,
        "chain_id": 2,
        "name": "Doichain",
    },
    "blast": {
        "magic": bytes.fromhex("b3c4fda2"),
        "auxpow_start": 1,
        "chain_ids": (0x1940, 0x00A4),
        "name": "BLAST",
        "enforce_chain_id": True,
    },
}


def block_data_files(blocks_dir: Path) -> list[Path]:
    """Return numbered ``blkNNNN.dat`` files, excluding legacy ``blkindex.dat``."""
    return sorted(
        path for path in blocks_dir.glob("blk*.dat") if path.name[3:-4].isdigit()
    )


@lru_cache(maxsize=256)
def _xor_translate_table(key_byte: int) -> bytes:
    return bytes(b ^ key_byte for b in range(256))


def _deobfuscate(data: bytes, xor_key: bytes) -> bytes:
    """XOR-deobfuscate ``blk*.dat`` contents using a cyclic key."""
    if not xor_key:
        return data
    klen = len(xor_key)
    out = bytearray(data)
    for offset, key_byte in enumerate(xor_key):
        out[offset::klen] = out[offset::klen].translate(_xor_translate_table(key_byte))
    return bytes(out)


def iter_blocks_from_file(
    filepath: Path,
    magic: bytes,
    xor_key: bytes = b"",
) -> Generator[tuple[int, bytes], None, None]:
    """Yield ``(block_offset, block_data)`` records from a ``blk*.dat`` file."""
    data = filepath.read_bytes()
    if xor_key:
        data = _deobfuscate(data, xor_key)
    pos = 0
    size = len(data)
    while pos < size - 8:
        m = data[pos : pos + 4]
        if m != magic:
            next_pos = data.find(magic, pos)
            if next_pos == -1:
                break
            pos = next_pos
        block_size = struct.unpack_from("<I", data, pos + 4)[0]
        if block_size == 0 or pos + 8 + block_size > size:
            raise ValueError(
                f"{filepath}: invalid block size {block_size} at offset {pos} "
                f"for {size}-byte file"
            )
        yield pos, data[pos + 8 : pos + 8 + block_size]
        pos += 8 + block_size


def child_chain_id(version: int) -> int:
    """Return the 16-bit AuxPoW chain ID encoded in a block version."""
    return (version >> 16) & 0xFFFF


def chain_scope_rejection(
    child_version: int, chain_config: Mapping[str, object]
) -> str | None:
    """Return why ``child_version`` falls outside ``chain_config`` scope, or None."""
    if chain_config.get("enforce_chain_id"):
        allowed_chain_ids = chain_config.get("chain_ids")
        if allowed_chain_ids is None:
            allowed_chain_ids = (chain_config["chain_id"],)
        if child_chain_id(child_version) not in allowed_chain_ids:  # type: ignore[operator]
            return "chain_id_mismatch"
    excluded_mask = int(chain_config.get("excluded_version_mask", 0))  # type: ignore[arg-type]
    if excluded_mask and child_version & excluded_mask:
        return "excluded_version"
    return None


BLOCKBOOK_BASE = "https://btcvexplorer.com"
BTCV_START_HEIGHT = 58420
BTCV_TIP_HEIGHT = 228360
BLOCKBOOK_USER_AGENT = "merge-mining-research/bitcoin-vault-extractor"
FAKE_AUXPOW_PREFORK_BLOCKS: set[str] = {
    "00000000000000002027ff541d87aa8c8f86b6c9a0d382e64317fd0759a3e059",
    "00000000000000001f681336cb01354a5f61116fd7441822b4dfa43ee000ecc2",
    "0000000000000000297cdc35b437991e391665d027bde8e3e67bfa3cb4364911",
    "00000000000000000491ee8ac245c4cc31e64ee1e5d00ae9b0d258c17dd97ad1",
}


class BlockbookClient:
    """Throttled stdlib HTTP client for Blockbook v2 + ``/api/rawblock`` endpoints."""

    def __init__(self, base: str, rate: float):
        self.base = base.rstrip("/")
        self.rate = rate
        self._last_req = 0.0

    def _throttle(self) -> None:
        now = time.time()
        wait = self.rate - (now - self._last_req)
        if wait > 0:
            time.sleep(wait)
        self._last_req = time.time()

    def get_json(self, path: str, retries: int = 5):
        delay = 5
        last_err = None
        for attempt in range(retries):
            self._throttle()
            req = urllib.request.Request(
                self.base + path, headers={"User-Agent": BLOCKBOOK_USER_AGENT}
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503, 504):
                    last_err = f"HTTP {e.code}"
                else:
                    raise RuntimeError(f"HTTP {e.code} for {path}: {e.read()[:200]!r}")
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_err = str(e)
            print(
                f"  [warn] {path}: {last_err} - backing off {delay}s (attempt {attempt + 1}/{retries})",
                flush=True,
            )
            time.sleep(delay)
            delay = min(delay * 3, 300)
        raise RuntimeError(f"giving up on {path} after {retries} attempts: {last_err}")

    def get_hash_for_height(self, height: int) -> str:
        d = self.get_json(f"/api/v2/block/{height}?page=1&pageSize=1")
        return d["hash"]

    def get_raw_block(self, blockhash: str) -> str:
        d = self.get_json(f"/api/rawblock/{blockhash}")
        return d["hex"]


CAUXPOW_PARSE_ERRORS = (
    IndexError,
    KeyError,
    TypeError,
    struct.error,
    ValueError,
)
DUMMY_PARENT_BITS = frozenset({0, 0x7FFFFFFF})

BLOCK_VERSION_ALGO_MASK = 7 << 9
VERSIONBITS_PAYLOAD_MASK = 0x1FFFFFFF
MYRIADCOIN_ALGO_SHA256D = 0
ARGENTUM_VERSION_SHA256D = 1 << 9
BITMARK_ALGO_SHA256D = 1
FRACTAL_AUXPOW_CHAIN_ID = 0x2024
ELCASH_AUXPOW_CHAIN_ID = 0x2137
SYSCOIN_LEGACY_CHAIN_ID = 0x1000
SYSCOIN_CURRENT_CHAIN_ID = 0x0010

FIELDNAMES = [
    "chain_slug",
    "child_hash_internal_hex",
    "child_hash_display_hex",
    "child_version",
    "parent_header_hash_internal_hex",
    "parent_header_hash_display_hex",
    "parent_header_hex",
    "parent_prev_hash_display_hex",
    "parent_time",
    "parent_bits_hex",
    "parent_coinbase_scriptsig_hex",
    "parent_coinbase_outputs_hex",
    "vChainMerkleBranch_len",
    "vChainMerkleBranch_internal_hex",
    "nChainIndex",
    "computed_chain_merkle_root_internal_hex",
    "commitment_source",
    "commitment_root_internal_hex",
    "commitment_merkle_size",
    "commitment_merkle_nonce",
    "commitment_auxpow_offset",
    "commitment_census_height",
    "commitment_census_block_time",
    "commitment_tuple",
    "commitment_size_status",
    "chain_merkle_root_ok",
    "lcg_residue",
    "lcg_modulus",
    "candidate_chain_slugs",
    "candidate_chain_ids",
    "expected_index",
    "expected_index_ok",
    "expected_index_enforced",
    "inference_status",
]

SKIP_COUNTER_KEYS = (
    "skipped_non_sha256d",
    "skipped_non_auxpow",
    "skipped_pos",
    "skipped_chain_id_mismatch",
    "skipped_excluded_version",
    "skipped_prefork",
    "skipped_dummy",
    "skipped_non_btc_difficulty",
)


@dataclass(frozen=True)
class SidecarChainAdapter:
    """Per-chain framing, version/algorithm gate, and RPC/archive defaults."""

    key: str
    registry_slug: str
    blkdat_magic: bytes | None = None
    blkdat_scope_config: Mapping[str, object] | None = None
    default_start: int = 0
    default_end: int | None = None
    default_rpc_url: str | None = None
    rpc_env_prefix: str | None = None
    default_rpc_user: str | None = None
    rpc_mode: str = "raw_getblock"
    algo_check: Callable[[int], bool] | None = None
    enforce_chain_id: bool = False
    allowed_chain_ids: tuple[int, ...] = ()
    chain_id_fn: Callable[[int], int] = child_chain_id
    prefork_skip_hashes: frozenset[str] = frozenset()
    skip_dummy_parents: bool = False
    require_parent_outputs: bool = False
    slug_for_version: Callable[[int], str] | None = None
    expected_chain_id_for_version: Callable[[int], int] | None = None

    def resolve_slug(self, child_version: int) -> str:
        """Return the ``auxpow_registry`` slug for a given child block version."""
        if self.slug_for_version is not None:
            return self.slug_for_version(child_version)
        return self.registry_slug

    def resolve_expected_chain_id(self, child_version: int) -> int | None:
        """Return a version-derived consensus chain ID override when a chain changed IDs."""
        if self.expected_chain_id_for_version is not None:
            return self.expected_chain_id_for_version(child_version)
        return None

    def check_version_gate(self, child_version: int) -> str | None:
        """Apply algorithm, AuxPoW-flag, and chain-scope gates in order.

        Algorithm checks run before any 80-byte slice or child-header hash so
        variable-length non-SHA-256d blocks (such as Bitmark Equihash headers)
        are rejected before byte-slice parsing.
        """
        if self.algo_check is not None and not self.algo_check(child_version):
            return "non_sha256d"
        if not (child_version & VERSION_AUXPOW):
            return "non_auxpow"
        if self.blkdat_scope_config is not None:
            rejection = chain_scope_rejection(
                child_version, dict(self.blkdat_scope_config)
            )
            if rejection is not None:
                return rejection
        if self.enforce_chain_id:
            if self.chain_id_fn(child_version) not in self.allowed_chain_ids:
                return "chain_id_mismatch"
        return None


def _myriadcoin_is_sha256d(version: int) -> bool:
    return ((version & BLOCK_VERSION_ALGO_MASK) >> 9) == MYRIADCOIN_ALGO_SHA256D


def _argentum_is_sha256d(version: int) -> bool:
    return (version & BLOCK_VERSION_ALGO_MASK) == ARGENTUM_VERSION_SHA256D


def _bitmark_is_sha256d(version: int) -> bool:
    return ((version & BLOCK_VERSION_ALGO_MASK) >> 9) == BITMARK_ALGO_SHA256D


def _blast_slug_for_version(version: int) -> str:
    return "blast-rotated" if child_chain_id(version) == 0x00A4 else "blast-launch"


def _syscoin_chain_id(version: int) -> int:
    """Extract Syscoin's AuxPoW chain ID while masking BIP9 top version bits.

    Live Syscoin chain-2 mainnet blocks use ``0x10000104`` (chain ID 4096) in the
    pre-NEVM era and ``0x20100180`` (BIP9 ``0x20000000`` | chain ID 16) post-NEVM.
    """
    return ((version & VERSIONBITS_PAYLOAD_MASK) >> 16) & 0xFFFF


_BLKDAT_RPC_OVERLAYS: dict[str, dict[str, object]] = {
    "namecoin": {
        "default_start": 19_200,
        "default_rpc_url": "http://127.0.0.1:8436",
        "rpc_env_prefix": "NAMECOIN",
    },
    "devcoin": {
        "default_start": 25_000,
        "default_rpc_url": "http://127.0.0.1:52332",
        "rpc_env_prefix": "DEVCOIN",
    },
    "doichain": {
        "default_start": 1,
        "default_rpc_url": "http://127.0.0.1:8339",
        "rpc_env_prefix": "DOICHAIN",
    },
    "blast": {
        "registry_slug": "blast-launch",
        "slug_for_version": _blast_slug_for_version,
    },
}


def _build_adapters() -> dict[str, SidecarChainAdapter]:
    by_name: dict[str, SidecarChainAdapter] = {}
    for key, cfg in BLKDAT_CHAINS.items():
        overlay = _BLKDAT_RPC_OVERLAYS.get(key, {})
        by_name[key] = SidecarChainAdapter(
            key=key,
            registry_slug=str(overlay.get("registry_slug", key)),
            blkdat_magic=cfg["magic"],
            blkdat_scope_config=cfg,
            default_start=int(overlay.get("default_start", 0)),
            default_rpc_url=(
                str(overlay["default_rpc_url"])
                if "default_rpc_url" in overlay
                else None
            ),
            rpc_env_prefix=str(overlay.get("rpc_env_prefix", key.upper())),
            slug_for_version=overlay.get("slug_for_version"),  # type: ignore[arg-type]
        )

    extra_adapters = [
        SidecarChainAdapter(
            key="myriadcoin",
            registry_slug="myriadcoin-sha256d",
            blkdat_magic=bytes.fromhex("af4576ee"),
            default_start=1_402_000,
            default_rpc_url="http://127.0.0.1:10889",
            rpc_env_prefix="XMY",
            default_rpc_user="myriadcoin",
            algo_check=_myriadcoin_is_sha256d,
        ),
        SidecarChainAdapter(
            key="argentum",
            registry_slug="argentum-sha256d",
            blkdat_magic=bytes.fromhex("fbc1b8dc"),
            default_start=1_825_000,
            default_rpc_url="http://127.0.0.1:13581",
            rpc_env_prefix="ARG",
            default_rpc_user="argentum",
            algo_check=_argentum_is_sha256d,
        ),
        SidecarChainAdapter(
            key="bitmark",
            registry_slug="bitmark-sha256d",
            blkdat_magic=bytes.fromhex("f9beb4d9"),
            default_start=450_947,
            default_rpc_url="http://127.0.0.1:9266",
            rpc_env_prefix="BTMK",
            default_rpc_user="bitmark",
            algo_check=_bitmark_is_sha256d,
            enforce_chain_id=True,
            allowed_chain_ids=(91,),
        ),
        SidecarChainAdapter(
            key="unobtanium",
            registry_slug="unobtanium",
            blkdat_magic=bytes.fromhex("03d5b503"),
            default_start=600_000,
            default_rpc_url="http://127.0.0.1:65535",
            rpc_env_prefix="UNO",
            default_rpc_user="uno",
        ),
        SidecarChainAdapter(
            key="syscoin",
            registry_slug="syscoin-chain2",
            default_start=1_973,
            default_rpc_url="http://127.0.0.1:8370",
            rpc_env_prefix="SYSCOIN",
            enforce_chain_id=True,
            allowed_chain_ids=(SYSCOIN_CURRENT_CHAIN_ID, SYSCOIN_LEGACY_CHAIN_ID),
            chain_id_fn=_syscoin_chain_id,
            expected_chain_id_for_version=_syscoin_chain_id,
        ),
        SidecarChainAdapter(
            key="terracoin",
            registry_slug="terracoin",
            blkdat_magic=bytes.fromhex("42babe56"),
            default_start=833_000,
            default_rpc_url="http://127.0.0.1:13332",
            rpc_env_prefix="TERRACOIN",
            enforce_chain_id=True,
            allowed_chain_ids=(50,),
        ),
        SidecarChainAdapter(
            key="emercoin",
            registry_slug="emercoin",
            blkdat_magic=None,
            default_start=219_809,
            default_rpc_url="http://127.0.0.1:6662",
            rpc_env_prefix="EMC",
            default_rpc_user="emercoin",
            rpc_mode="emercoin_hybrid",
            enforce_chain_id=True,
            allowed_chain_ids=(666,),
        ),
        SidecarChainAdapter(
            key="fractal",
            registry_slug="fractal",
            default_start=1,
            default_rpc_url="http://127.0.0.1:18332",
            rpc_env_prefix="FRACTAL",
            rpc_mode="fractal_header",
            enforce_chain_id=True,
            allowed_chain_ids=(FRACTAL_AUXPOW_CHAIN_ID,),
        ),
        SidecarChainAdapter(
            key="elcash",
            registry_slug="elcash",
            blkdat_magic=bytes.fromhex("656c636d"),
            default_start=0,
            default_rpc_url="http://127.0.0.1:18432",
            rpc_env_prefix="ELCASH",
            enforce_chain_id=True,
            allowed_chain_ids=(ELCASH_AUXPOW_CHAIN_ID,),
        ),
        SidecarChainAdapter(
            key="elastos",
            registry_slug="elastos",
            default_start=177_000,
            default_rpc_url="http://127.0.0.1:20336",
            rpc_env_prefix="ELASTOS",
            rpc_mode="elastos_jsonrpc2",
            skip_dummy_parents=True,
            require_parent_outputs=True,
        ),
        SidecarChainAdapter(
            key="bitcoin-vault",
            registry_slug="bitcoin-vault",
            default_start=BTCV_START_HEIGHT,
            default_end=BTCV_TIP_HEIGHT + 1,
            rpc_mode="blockbook",
            prefork_skip_hashes=frozenset(
                h.lower() for h in FAKE_AUXPOW_PREFORK_BLOCKS
            ),
        ),
    ]
    for adapter in extra_adapters:
        by_name[adapter.key] = adapter

    aliases = {
        "myriadcoin-sha256d": "myriadcoin",
        "argentum-sha256d": "argentum",
        "bitmark-sha256d": "bitmark",
        "syscoin-chain2": "syscoin",
        "btcv": "bitcoin-vault",
    }
    for alias, target in aliases.items():
        by_name[alias] = by_name[target]
    return by_name


SIDECAR_ADAPTERS = _build_adapters()


def default_output_for_chain(chain_key: str) -> Path:
    """Return ``data/<adapter.key>_auxpow_chainid_sidecar.csv`` for ``chain_key``."""
    adapter = SIDECAR_ADAPTERS[chain_key]
    return PROJECT_ROOT / "data" / f"{adapter.key}_auxpow_chainid_sidecar.csv"


def connect_census(path: Path | None) -> dict[bytes, ParentCommitment] | None:
    """Load the ``coinbase_mergemining_v1`` census DB into an in-memory commitment map."""
    if path is None:
        return None
    if not path.exists():
        raise FileNotFoundError(f"census DB not found: {path}")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            """
            SELECT block_hash, block_height, block_time, auxpow_present,
                   auxpow_merkle_root, auxpow_merkle_size,
                   auxpow_merkle_nonce, auxpow_offset
            FROM coinbase_mergemining_v1
            """
        )
        census: dict[bytes, ParentCommitment] = {}
        for (
            block_hash,
            height,
            block_time,
            present,
            root,
            size,
            nonce,
            offset,
        ) in rows:
            if present:
                commitment = ParentCommitment(
                    merkle_root=(
                        hash_from_display_bytes(bytes(root))
                        if root is not None
                        else None
                    ),
                    merkle_size=size,
                    merkle_nonce=nonce,
                    source="census",
                    auxpow_offset=offset,
                    census_height=height,
                    census_block_time=block_time,
                )
            else:
                commitment = ParentCommitment(
                    merkle_root=None,
                    merkle_size=None,
                    merkle_nonce=None,
                    source="census_no_auxpow",
                    census_height=height,
                    census_block_time=block_time,
                )
            census[bytes(block_hash)] = commitment
        return census
    finally:
        conn.close()


def detect_xor_key(blocks_dir: Path, cli_key_hex: str | None) -> bytes:
    """Resolve the blk*.dat XOR obfuscation key."""
    if cli_key_hex:
        return bytes.fromhex(cli_key_hex)
    xor_path = blocks_dir / "xor.dat"
    if xor_path.is_file():
        return xor_path.read_bytes()
    return b""


def parse_auxpow_tail_for_sidecar(block_data: bytes) -> tuple[dict, int]:
    """Parse the AuxPoW tail at offset 80 while retaining chain-merkle branch fields."""
    if len(block_data) <= 80:
        raise ValueError("truncated AuxPoW block payload")
    return read_auxpow(block_data, 80)


def parent_coinbase_scriptsig(auxpow: dict) -> bytes:
    """Return the AuxPoW parent coinbase's first-input scriptSig, or ``b""`` if it has no inputs."""
    coinbase_tx = auxpow["coinbase_tx"]
    if not coinbase_tx["vin"]:
        return b""
    return coinbase_tx["vin"][0]["scriptsig"]


def parent_coinbase_outputs_hex(auxpow: dict) -> str:
    """Return the AuxPoW parent coinbase's output scripts as ``;``-joined hex."""
    return ";".join(
        txout["pkscript"].hex() for txout in auxpow["coinbase_tx"].get("vout", [])
    )


def infer_row(
    *,
    chain_slug: str,
    child_header_raw: bytes | None,
    child_version: int,
    auxpow: dict,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    child_hash_internal: bytes | None = None,
    chain_merkle_leaf_internal: bytes | None = None,
    expected_chain_id: int | None = None,
) -> dict[str, object]:
    """Build one FIELDNAMES-shaped sidecar row for a single AuxPoW-bearing child block."""
    if child_hash_internal is None:
        if child_header_raw is None:
            raise ValueError("child_header_raw or child_hash_internal is required")
        child_hash_internal = hash_from_header_bytes(child_header_raw)
    elif len(child_hash_internal) != 32:
        raise ValueError("child_hash_internal must be 32 bytes")

    leaf_hash = (
        child_hash_internal
        if chain_merkle_leaf_internal is None
        else chain_merkle_leaf_internal
    )
    parent_header_raw = auxpow["parent_header_raw"]
    parent = parse_parent_header(parent_header_raw)
    parent_hash_internal = hash_from_header_bytes(parent_header_raw)
    scriptsig = parent_coinbase_scriptsig(auxpow)
    chain_branch = auxpow["chain_merkle_branch"]
    chain_index = auxpow["chain_index"]
    branch_len = len(chain_branch)
    computed_root = fold_merkle_branch(leaf_hash, chain_branch, chain_index)

    commitment = parent_commitment_for_proof(
        census_conn, parent_hash_internal, scriptsig
    )
    size_status = commitment_size_status(commitment.merkle_size, branch_len)
    root_ok: bool | str = ""
    if commitment.merkle_root is not None:
        root_ok = computed_root == commitment.merkle_root

    residue: int | str = ""
    modulus: int | str = ""
    candidate_slugs = ""
    candidate_ids = ""
    expected_index: int | str = ""
    expected_index_ok: bool | str = ""
    expected_index_enforced: bool | str = ""
    inference_status = ""

    source_chain = get_chain(chain_slug)
    if source_chain is not None and commitment.merkle_nonce is not None:
        slot_chain_id = (
            source_chain.chain_id if expected_chain_id is None else expected_chain_id
        )
        expected = auxpow_lcg_index(
            commitment.merkle_nonce,
            slot_chain_id,
            branch_len,
        )
        expected_index = expected
        expected_index_ok = expected == chain_index
        expected_index_enforced = source_chain.slot_enforcement == "consensus"

    if commitment.merkle_root is None:
        inference_status = f"skip:{commitment.source}"
    elif not root_ok:
        inference_status = "skip:chain_merkle_root_mismatch"
    elif not size_status_allows_inference(size_status):
        inference_status = f"skip:{size_status}"
    elif commitment.merkle_nonce is None:
        inference_status = "skip:missing_merkle_nonce"
    else:
        try:
            residue = lcg_chain_id_residue(
                commitment.merkle_nonce,
                chain_index,
                branch_len,
            )
            modulus = 1 << branch_len
            candidates = candidate_chains_for_residue(residue, branch_len)
            candidate_slugs = ";".join(chain.slug for chain in candidates)
            candidate_ids = ";".join(str(chain.chain_id) for chain in candidates)
            inference_status = "inferred"
        except ValueError as exc:
            inference_status = f"skip:{exc}"

    commitment_tuple = ""
    if (
        commitment.merkle_root is not None
        and commitment.merkle_size is not None
        and commitment.merkle_nonce is not None
    ):
        commitment_tuple = (
            f"{parent_hash_internal.hex()}:"
            f"{commitment.merkle_root.hex()}:"
            f"{commitment.merkle_size}:"
            f"{commitment.merkle_nonce}"
        )

    return {
        "chain_slug": chain_slug,
        "child_hash_internal_hex": child_hash_internal.hex(),
        "child_hash_display_hex": hash_to_display_hex(child_hash_internal),
        "child_version": child_version,
        "parent_header_hash_internal_hex": parent_hash_internal.hex(),
        "parent_header_hash_display_hex": hash_to_display_hex(parent_hash_internal),
        "parent_header_hex": parent_header_raw.hex(),
        "parent_prev_hash_display_hex": parent["prev_hash"],
        "parent_time": parent["time"],
        "parent_bits_hex": parent["bits_hex"],
        "parent_coinbase_scriptsig_hex": scriptsig.hex(),
        "parent_coinbase_outputs_hex": parent_coinbase_outputs_hex(auxpow),
        "vChainMerkleBranch_len": branch_len,
        "vChainMerkleBranch_internal_hex": ";".join(h.hex() for h in chain_branch),
        "nChainIndex": chain_index,
        "computed_chain_merkle_root_internal_hex": computed_root.hex(),
        "commitment_source": commitment.source,
        "commitment_root_internal_hex": (
            commitment.merkle_root.hex() if commitment.merkle_root is not None else ""
        ),
        "commitment_merkle_size": (
            commitment.merkle_size if commitment.merkle_size is not None else ""
        ),
        "commitment_merkle_nonce": (
            commitment.merkle_nonce if commitment.merkle_nonce is not None else ""
        ),
        "commitment_auxpow_offset": (
            commitment.auxpow_offset if commitment.auxpow_offset is not None else ""
        ),
        "commitment_census_height": (
            commitment.census_height if commitment.census_height is not None else ""
        ),
        "commitment_census_block_time": commitment.census_block_time or "",
        "commitment_tuple": commitment_tuple,
        "commitment_size_status": size_status,
        "chain_merkle_root_ok": root_ok,
        "lcg_residue": residue,
        "lcg_modulus": modulus,
        "candidate_chain_slugs": candidate_slugs,
        "candidate_chain_ids": candidate_ids,
        "expected_index": expected_index,
        "expected_index_ok": expected_index_ok,
        "expected_index_enforced": expected_index_enforced,
        "inference_status": inference_status,
    }


def _new_stats() -> dict[str, int]:
    return {
        "blocks": 0,
        "auxpow": 0,
        "written": 0,
        **{key: 0 for key in SKIP_COUNTER_KEYS},
        "parse_errors": 0,
        "fetch_errors": 0,
    }


def _passes_parent_filters(
    adapter: SidecarChainAdapter,
    auxpow: dict,
    *,
    btc_difficulty_only: bool,
    stats: dict[str, int],
) -> bool:
    parent_raw = auxpow["parent_header_raw"]
    parent = parse_parent_header(parent_raw)
    if adapter.skip_dummy_parents and parent["bits"] in DUMMY_PARENT_BITS:
        stats["skipped_dummy"] += 1
        return False
    if adapter.require_parent_outputs and not auxpow["coinbase_tx"].get("vout"):
        stats["skipped_dummy"] += 1
        return False
    if btc_difficulty_only:
        parent_hash_internal = hash_from_header_bytes(parent_raw)
        if not hash_meets_btc_difficulty(parent_hash_internal, parent["bits"]):
            stats["skipped_non_btc_difficulty"] += 1
            return False
    return True


def decode_wire_block_for_sidecar(
    adapter: SidecarChainAdapter,
    block_data: bytes,
    *,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    btc_difficulty_only: bool,
    stats: dict[str, int],
    expected_child_hash_display: str | None = None,
) -> dict[str, object] | None:
    """Gate, authenticate, and decode one serialized wire block or compact header+proof.

    ``ChildHeaderValidationError`` (an authenticated child-hash mismatch) is never
    caught as a parse error and aborts immediately.
    """
    if len(block_data) < 4:
        stats["parse_errors"] += 1
        return None
    child_version = struct.unpack_from("<i", block_data, 0)[0]
    rejection = adapter.check_version_gate(child_version)
    if rejection is not None:
        stats[f"skipped_{rejection}"] += 1
        return None
    if len(block_data) < 80:
        stats["parse_errors"] += 1
        return None

    child_header_raw = block_data[:80]
    parsed_child = parse_child_header(
        child_header_raw, expected_hash_display=expected_child_hash_display
    )

    child_display = hash_to_display_hex(
        bytes.fromhex(str(parsed_child["child_block_hash"]))
    )
    if child_display in adapter.prefork_skip_hashes:
        stats["skipped_prefork"] += 1
        return None

    stats["auxpow"] += 1
    try:
        auxpow, _ = parse_auxpow_tail_for_sidecar(block_data)
        if not _passes_parent_filters(
            adapter,
            auxpow,
            btc_difficulty_only=btc_difficulty_only,
            stats=stats,
        ):
            return None
        return infer_row(
            chain_slug=adapter.resolve_slug(child_version),
            child_header_raw=child_header_raw,
            child_version=child_version,
            auxpow=auxpow,
            census_conn=census_conn,
            expected_chain_id=adapter.resolve_expected_chain_id(child_version),
        )
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None


def _auxpow_from_decoded_json(ap: Mapping[str, object]) -> dict:
    """Normalize a decoded RPC ``auxpow`` JSON object into ``read_auxpow`` shape."""
    parent_field = ap.get("parentblock")
    if parent_field is None:
        parent_field = ap.get("parent_block")
    if isinstance(parent_field, str):
        parent_header_raw = bytes.fromhex(parent_field)
        parse_parent_header(parent_header_raw)
    elif isinstance(parent_field, Mapping):
        parent_header_raw = serialize_block_header(
            version=int(parent_field["version"]),
            previous_block_hash=str(parent_field["previousblockhash"]),
            merkle_root=str(parent_field["merkleroot"]),
            timestamp=int(parent_field["time"]),
            bits=parent_field["bits"],
            nonce=int(parent_field["nonce"]),
        )
        expected_parent_hash = str(parent_field.get("hash", "")).strip().lower()
        if expected_parent_hash:
            computed = hash_to_display_hex(hash_from_header_bytes(parent_header_raw))
            if computed != expected_parent_hash:
                raise ValueError(
                    f"parent header hash mismatch: computed={computed} rpc={expected_parent_hash}"
                )
    else:
        raise ValueError("missing decoded parentblock/parent_block")

    tx = ap.get("tx")
    if tx is None:
        tx = ap.get("coinbasetx")
    if not isinstance(tx, Mapping):
        raise ValueError("missing decoded AuxPoW coinbase transaction")
    vin_raw = tx.get("vin")
    if not isinstance(vin_raw, list) or not vin_raw:
        vins: list[dict[str, bytes]] = []
    else:
        cb_hex = str(vin_raw[0].get("coinbase", ""))
        vins = [{"scriptsig": bytes.fromhex(cb_hex)}]

    vout_raw = tx.get("vout")
    vouts: list[dict[str, bytes]] = []
    if isinstance(vout_raw, list):
        for item in vout_raw:
            if not isinstance(item, Mapping):
                continue
            spk = item.get("scriptPubKey")
            if isinstance(spk, Mapping) and "hex" in spk:
                vouts.append({"pkscript": bytes.fromhex(str(spk["hex"]))})
            elif "pkscript" in item:
                vouts.append({"pkscript": bytes.fromhex(str(item["pkscript"]))})

    raw_branch = ap.get("chainmerklebranch")
    if not isinstance(raw_branch, list):
        raise ValueError("decoded auxpow JSON lacks chainmerklebranch")
    chain_merkle_branch = [hash_from_display_hex(str(item)) for item in raw_branch]

    if "chainmerkleindex" in ap:
        chain_index = int(ap["chainmerkleindex"])
    elif "chainindex" in ap:
        chain_index = int(ap["chainindex"])
    else:
        raise ValueError("decoded auxpow JSON lacks chainmerkleindex/chainindex")

    return {
        "coinbase_tx": {"vin": vins, "vout": vouts},
        "chain_merkle_branch": chain_merkle_branch,
        "chain_index": chain_index,
        "parent_header_raw": parent_header_raw,
    }


def decode_elastos_block_for_sidecar(
    adapter: SidecarChainAdapter,
    block: Mapping[str, object],
    *,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    btc_difficulty_only: bool,
    stats: dict[str, int],
) -> dict[str, object] | None:
    """Authenticate an Elastos 84-byte ``BaseHeader`` + ``auxpow`` hex payload."""
    ap_hex = block.get("auxpow")
    if not isinstance(ap_hex, str) or not ap_hex:
        stats["skipped_non_auxpow"] += 1
        return None
    stats["auxpow"] += 1
    try:
        child_version = int(block["version"])
        height = int(block["height"])
        if not 0 <= height <= 0xFFFFFFFF:
            raise ValueError("Elastos height out of uint32 range")
        header80 = serialize_block_header(
            version=child_version,
            previous_block_hash=str(block["previousblockhash"]),
            merkle_root=str(block["merkleroot"]),
            timestamp=int(block["time"]),
            bits=block["bits"],
            nonce=int(block["nonce"]),
        )
        base_header_84 = header80 + struct.pack("<I", height)
        child_hash_internal = sha256d(base_header_84)
        expected_display = str(block["hash"]).strip().lower()
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None

    if len(expected_display) != 64:
        raise ChildHeaderValidationError("Elastos block hash must be 32-byte hex")
    try:
        elastos_merkle_leaf = bytes.fromhex(expected_display)
    except ValueError as exc:
        raise ChildHeaderValidationError(
            "Elastos block hash must be 32-byte hex"
        ) from exc
    if hash_to_display_hex(child_hash_internal) != expected_display:
        raise ChildHeaderValidationError(
            f"Elastos BaseHeader hash mismatch at height {height}"
        )

    try:
        auxpow, _ = read_auxpow(bytes.fromhex(ap_hex), 0)
        if not _passes_parent_filters(
            adapter,
            auxpow,
            btc_difficulty_only=btc_difficulty_only,
            stats=stats,
        ):
            return None
        return infer_row(
            chain_slug=adapter.resolve_slug(child_version),
            child_header_raw=None,
            child_version=child_version,
            auxpow=auxpow,
            census_conn=census_conn,
            child_hash_internal=child_hash_internal,
            chain_merkle_leaf_internal=elastos_merkle_leaf,
            expected_chain_id=adapter.resolve_expected_chain_id(child_version),
        )
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None


def decode_json_block_for_sidecar(
    adapter: SidecarChainAdapter,
    block: Mapping[str, object],
    *,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    btc_difficulty_only: bool,
    stats: dict[str, int],
) -> dict[str, object] | None:
    """Decode a verbose ``getblock`` JSON dict (or JSONL record) into a sidecar row."""
    if adapter.rpc_mode == "elastos_jsonrpc2":
        return decode_elastos_block_for_sidecar(
            adapter,
            block,
            census_conn=census_conn,
            btc_difficulty_only=btc_difficulty_only,
            stats=stats,
        )

    if adapter.rpc_mode == "emercoin_hybrid":
        if block.get("flags") != "proof-of-work":
            stats["skipped_pos"] += 1
            return None

    if "hex" in block and isinstance(block["hex"], str):
        expected_hash = (
            str(block["hash"]).strip().lower() if block.get("hash") else None
        )
        return decode_wire_block_for_sidecar(
            adapter,
            bytes.fromhex(block["hex"]),
            census_conn=census_conn,
            btc_difficulty_only=btc_difficulty_only,
            stats=stats,
            expected_child_hash_display=expected_hash,
        )

    try:
        child_version = int(block["version"])
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None

    rejection = adapter.check_version_gate(child_version)
    if rejection is not None:
        stats[f"skipped_{rejection}"] += 1
        return None

    ap = block.get("auxpow")
    if not ap:
        stats["skipped_non_auxpow"] += 1
        return None

    try:
        child_header_raw = serialize_block_header(
            version=child_version,
            previous_block_hash=str(block["previousblockhash"]),
            merkle_root=str(block["merkleroot"]),
            timestamp=int(block["time"]),
            bits=block["bits"],
            nonce=int(block["nonce"]),
        )
        expected_hash = str(block["hash"]).strip().lower()
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None

    parse_child_header(child_header_raw, expected_hash_display=expected_hash)

    if expected_hash in adapter.prefork_skip_hashes:
        stats["skipped_prefork"] += 1
        return None

    stats["auxpow"] += 1
    try:
        if isinstance(ap, str):
            auxpow, _ = read_auxpow(bytes.fromhex(ap), 0)
        elif isinstance(ap, Mapping):
            auxpow = _auxpow_from_decoded_json(ap)
        else:
            raise ValueError("unsupported auxpow field type")

        if not _passes_parent_filters(
            adapter,
            auxpow,
            btc_difficulty_only=btc_difficulty_only,
            stats=stats,
        ):
            return None
        return infer_row(
            chain_slug=adapter.resolve_slug(child_version),
            child_header_raw=child_header_raw,
            child_version=child_version,
            auxpow=auxpow,
            census_conn=census_conn,
            expected_chain_id=adapter.resolve_expected_chain_id(child_version),
        )
    except CAUXPOW_PARSE_ERRORS:
        stats["parse_errors"] += 1
        return None


def resolve_rpc_credentials(
    adapter: SidecarChainAdapter, args: argparse.Namespace
) -> tuple[str, str]:
    """Resolve JSON-RPC credentials via CLI flags, config/cookie files, or ``rpc_env``."""
    load_local_rpc_env()
    if args.rpc_user is not None or args.rpc_pass is not None:
        env_user = (
            os.environ.get(f"{adapter.rpc_env_prefix}_RPC_USER")
            if adapter.rpc_env_prefix
            else None
        )
        env_pass = (
            (
                os.environ.get(f"{adapter.rpc_env_prefix}_RPC_PASSWORD")
                or os.environ.get(f"{adapter.rpc_env_prefix}_RPC_PASS")
            )
            if adapter.rpc_env_prefix
            else None
        )
        user = (
            args.rpc_user
            if args.rpc_user is not None
            else (env_user or adapter.default_rpc_user or "")
        )
        password = args.rpc_pass if args.rpc_pass is not None else (env_pass or "")
        if password and not user:
            raise SystemExit(f"--rpc-pass requires --rpc-user for chain {adapter.key}")
        if user and not password and args.rpc_pass is None:
            raise SystemExit(f"--rpc-user requires --rpc-pass for chain {adapter.key}")
        return user, password
    if args.rpc_cookie:
        try:
            token = (
                Path(args.rpc_cookie).expanduser().read_text(encoding="utf-8").strip()
            )
        except OSError as exc:
            raise SystemExit(str(exc)) from exc
        if ":" not in token:
            raise SystemExit("--rpc-cookie file must contain user:password")
        return tuple(token.split(":", 1))  # type: ignore[return-value]
    if args.rpc_conf:
        try:
            text = Path(args.rpc_conf).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(str(exc)) from exc
        user_m = re.search(r"^rpcuser=(.+)$", text, re.MULTILINE)
        pass_m = re.search(r"^rpcpassword=(.+)$", text, re.MULTILINE)
        if not user_m or not pass_m:
            raise SystemExit(f"rpcuser/rpcpassword missing from {args.rpc_conf}")
        return user_m.group(1).strip(), pass_m.group(1).strip()

    if not adapter.rpc_env_prefix:
        return "", ""
    try:
        return rpc_auth_from_env(
            adapter.rpc_env_prefix,
            default_user=adapter.default_rpc_user,
        )
    except (OSError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc


def _build_rpc_client(
    adapter: SidecarChainAdapter, args: argparse.Namespace
) -> RpcClient:
    rpc_url = args.rpc_url or adapter.default_rpc_url
    if not rpc_url:
        raise SystemExit(f"--rpc-url is required for chain {adapter.key}")
    if adapter.rpc_mode == "elastos_jsonrpc2":
        return RpcClient(rpc_url, jsonrpc="2.0", timeout=120)
    user, password = resolve_rpc_credentials(adapter, args)
    return RpcClient(rpc_url, user=user, password=password, timeout=120)


def _rpc_chain_tip(adapter: SidecarChainAdapter, rpc: RpcClient) -> int:
    if adapter.rpc_mode == "elastos_jsonrpc2":
        return int(rpc.call("getcurrentheight", []))
    res = rpc.batch(
        [{"jsonrpc": "1.0", "id": 0, "method": "getblockcount", "params": []}]
    )[0]
    if res.get("error") is not None:
        raise RuntimeError(f"getblockcount failed: {res['error']}")
    return int(res["result"])


def _resume_checkpoint_path(output_path: Path) -> Path:
    return output_path.with_name(f"{output_path.name}.resume.json")


def _load_resume_state(
    output_path: Path,
    chain_key: str,
    base_start: int,
    btc_difficulty_only: bool,
    census_db: str | None,
) -> tuple[int, list[int], int | None]:
    ckpt = _resume_checkpoint_path(output_path)
    csv_nonempty = output_path.is_file() and output_path.stat().st_size > 0
    if csv_nonempty and not ckpt.is_file():
        raise SystemExit(
            f"cannot resume {output_path}: non-empty CSV has no checkpoint {ckpt}"
        )
    if not csv_nonempty:
        if ckpt.is_file():
            raise SystemExit(
                f"cannot resume {output_path}: checkpoint {ckpt} exists without CSV"
            )
        return base_start, [], None
    validate_append_schema(output_path, FIELDNAMES)
    data = json.loads(ckpt.read_text(encoding="utf-8"))
    if data.get("chain") != chain_key:
        raise SystemExit(
            f"cannot resume {output_path}: checkpoint chain {data.get('chain')!r} != {chain_key!r}"
        )
    if data.get("start_height") != base_start:
        raise SystemExit(
            f"cannot resume {output_path}: checkpoint start_height "
            f"{data.get('start_height')!r} != {base_start!r}"
        )
    if bool(data.get("btc_difficulty_only", False)) != bool(btc_difficulty_only):
        raise SystemExit(
            f"cannot resume {output_path}: checkpoint btc_difficulty_only "
            f"{data.get('btc_difficulty_only')!r} != {bool(btc_difficulty_only)!r}"
        )
    if data.get("census_db") != census_db:
        raise SystemExit(
            f"cannot resume {output_path}: checkpoint census_db "
            f"{data.get('census_db')!r} != {census_db!r}"
        )
    csv_bytes = int(data["csv_bytes"])
    actual_size = output_path.stat().st_size
    if actual_size < csv_bytes:
        raise SystemExit(
            f"cannot resume {output_path}: CSV size {actual_size} < checkpoint csv_bytes {csv_bytes}"
        )
    next_height = int(data["next_height"])
    if next_height < base_start:
        raise SystemExit(
            f"cannot resume {output_path}: checkpoint next_height {next_height} < {base_start}"
        )
    failed = sorted({int(h) for h in data.get("failed_heights", [])})
    return next_height, failed, csv_bytes


def _save_resume_state(
    output_path: Path,
    *,
    chain_key: str,
    start_height: int,
    btc_difficulty_only: bool,
    census_db: str | None,
    next_height: int,
    failed_heights: set[int],
    csv_bytes: int,
) -> None:
    ckpt = _resume_checkpoint_path(output_path)
    tmp = ckpt.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(
            {
                "chain": chain_key,
                "start_height": start_height,
                "btc_difficulty_only": bool(btc_difficulty_only),
                "census_db": census_db,
                "next_height": next_height,
                "failed_heights": sorted(failed_heights),
                "csv_bytes": csv_bytes,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, ckpt)


RowProgressItem = tuple[dict[str, object] | None, str, int | None, bool]


def _iter_blkdat_rows(
    adapter: SidecarChainAdapter,
    args: argparse.Namespace,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    stats: dict[str, int],
) -> Iterator[RowProgressItem]:
    if adapter.blkdat_magic is None:
        raise SystemExit(
            f"--blocks-dir is not supported for {adapter.key}; "
            "use --rpc-url, --blockbook-url, or JSONL --raw-blocks-file"
        )
    blocks_dir = Path(args.blocks_dir).expanduser()
    xor_key = detect_xor_key(blocks_dir, args.xor_key_hex)
    blk_files = block_data_files(blocks_dir)
    if not blk_files:
        raise SystemExit(f"no blk*.dat files found in {blocks_dir}")

    for blk_path in blk_files:
        for _offset, block_data in iter_blocks_from_file(
            blk_path, adapter.blkdat_magic, xor_key
        ):
            stats["blocks"] += 1
            row = decode_wire_block_for_sidecar(
                adapter,
                block_data,
                census_conn=census_conn,
                btc_difficulty_only=args.btc_difficulty_only,
                stats=stats,
            )
            if row is not None:
                yield row, blk_path.name, None, False


def _iter_raw_file_rows(
    adapter: SidecarChainAdapter,
    args: argparse.Namespace,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    stats: dict[str, int],
) -> Iterator[RowProgressItem]:
    raw_path = Path(args.raw_blocks_file).expanduser()
    if not raw_path.is_file():
        raise SystemExit(f"raw blocks file not found: {raw_path}")
    with raw_path.open(encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            text = raw_line.strip()
            if not text or text.startswith("#"):
                continue
            stats["blocks"] += 1
            if text.startswith("{"):
                try:
                    record = json.loads(text)
                except json.JSONDecodeError:
                    stats["parse_errors"] += 1
                    continue
                if not isinstance(record, Mapping):
                    stats["parse_errors"] += 1
                    continue
                row = decode_json_block_for_sidecar(
                    adapter,
                    record,
                    census_conn=census_conn,
                    btc_difficulty_only=args.btc_difficulty_only,
                    stats=stats,
                )
            else:
                if adapter.rpc_mode in {"emercoin_hybrid", "elastos_jsonrpc2"}:
                    raise SystemExit(
                        f"raw-hex lines are not supported for {adapter.key}; "
                        "supply JSONL records carrying required block metadata"
                    )
                try:
                    raw_bytes = bytes.fromhex(text)
                except ValueError:
                    stats["parse_errors"] += 1
                    continue
                row = decode_wire_block_for_sidecar(
                    adapter,
                    raw_bytes,
                    census_conn=census_conn,
                    btc_difficulty_only=args.btc_difficulty_only,
                    stats=stats,
                )
            if row is not None:
                yield row, f"{raw_path.name}:{line_no}", None, False


def _fetch_rpc_range(
    adapter: SidecarChainAdapter,
    client: RpcClient,
    bs: int,
    be: int,
    *,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    btc_difficulty_only: bool,
    stats: dict[str, int],
) -> list[RowProgressItem]:
    fetch_method = (
        "getblockheader" if adapter.rpc_mode == "fractal_header" else "getblock"
    )
    hash_calls = [
        {"jsonrpc": "1.0", "id": idx, "method": "getblockhash", "params": [h]}
        for idx, h in enumerate(range(bs, be))
    ]
    hash_replies = sorted(client.batch(hash_calls), key=lambda item: item["id"])
    hashes: list[str] = []
    for offset, reply in enumerate(hash_replies):
        if reply.get("error") is not None:
            raise RuntimeError(
                f"getblockhash failed at height {bs + offset}: {reply['error']}"
            )
        hashes.append(str(reply["result"]).strip().lower())

    block_calls = [
        {
            "jsonrpc": "1.0",
            "id": idx,
            "method": fetch_method,
            "params": (
                [bh, False, True]
                if adapter.rpc_mode == "fractal_header"
                else [bh, False]
            ),
        }
        for idx, bh in enumerate(hashes)
    ]
    block_replies = sorted(client.batch(block_calls), key=lambda item: item["id"])
    for offset, reply in enumerate(block_replies):
        if reply.get("error") is not None:
            raise RuntimeError(
                f"{fetch_method} failed at height {bs + offset}: {reply['error']}"
            )

    batch_out: list[RowProgressItem] = []
    for offset, reply in enumerate(block_replies):
        height = bs + offset
        stats["blocks"] += 1
        payload = reply["result"]
        if isinstance(payload, str):
            if not payload:
                stats["parse_errors"] += 1
                row = None
            else:
                row = decode_wire_block_for_sidecar(
                    adapter,
                    bytes.fromhex(payload),
                    census_conn=census_conn,
                    btc_difficulty_only=btc_difficulty_only,
                    stats=stats,
                    expected_child_hash_display=hashes[offset],
                )
        elif isinstance(payload, Mapping):
            row = decode_json_block_for_sidecar(
                adapter,
                payload,
                census_conn=census_conn,
                btc_difficulty_only=btc_difficulty_only,
                stats=stats,
            )
        else:
            stats["parse_errors"] += 1
            row = None
        batch_out.append((row, f"h={height}", height, False))
    return batch_out


def _iter_height_sequence(
    base_start: int,
    resume_start: int,
    end: int,
    retry_heights: list[int],
) -> list[int]:
    retries = [h for h in retry_heights if base_start <= h < min(resume_start, end)]
    return retries + list(range(resume_start, end))


def _iter_rpc_rows(
    adapter: SidecarChainAdapter,
    args: argparse.Namespace,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    stats: dict[str, int],
    *,
    base_start: int,
    start: int,
    retry_heights: list[int] | None = None,
    rpc: RpcClient | None = None,
) -> Iterator[RowProgressItem]:
    client = rpc if rpc is not None else _build_rpc_client(adapter, args)
    end = args.end
    if end is None:
        end = (
            adapter.default_end
            if adapter.default_end is not None
            else _rpc_chain_tip(adapter, client) + 1
        )
    batch_size = max(1, args.batch_size)
    raw_retries = retry_heights or []

    if adapter.rpc_mode == "elastos_jsonrpc2":
        for height in _iter_height_sequence(base_start, start, end, raw_retries):
            stats["blocks"] += 1
            try:
                block = client.call("getblockbyheight", [height])
            except Exception as exc:
                stats["fetch_errors"] += 1
                print(f"  [error] height {height}: {exc}", file=sys.stderr)
                yield None, f"h={height}", height, True
                continue
            if not isinstance(block, Mapping):
                stats["parse_errors"] += 1
                yield None, f"h={height}", height, False
                continue
            row = decode_elastos_block_for_sidecar(
                adapter,
                block,
                census_conn=census_conn,
                btc_difficulty_only=args.btc_difficulty_only,
                stats=stats,
            )
            yield row, f"h={height}", height, False
        return

    if adapter.rpc_mode == "emercoin_hybrid":
        for height in _iter_height_sequence(base_start, start, end, raw_retries):
            stats["blocks"] += 1
            try:
                block_hash = str(client.call("getblockhash", [height])).strip().lower()
                block = client.call("getblock", [block_hash])
            except Exception as exc:
                stats["fetch_errors"] += 1
                print(f"  [error] height {height}: {exc}", file=sys.stderr)
                yield None, f"h={height}", height, True
                continue
            if not isinstance(block, Mapping):
                stats["parse_errors"] += 1
                yield None, f"h={height}", height, False
                continue
            ap = block.get("auxpow")
            if (
                block.get("flags") == "proof-of-work"
                and ap
                and not (isinstance(ap, Mapping) and "chainmerklebranch" in ap)
            ):
                try:
                    raw_hex = client.call("getblock", [block_hash, False])
                except Exception as exc:
                    stats["fetch_errors"] += 1
                    print(f"  [error] height {height}: {exc}", file=sys.stderr)
                    yield None, f"h={height}", height, True
                    continue
                block = {"flags": "proof-of-work", "hash": block_hash, "hex": raw_hex}
            row = decode_json_block_for_sidecar(
                adapter,
                block,
                census_conn=census_conn,
                btc_difficulty_only=args.btc_difficulty_only,
                stats=stats,
            )
            yield row, f"h={height}", height, False
        return

    retries = [h for h in raw_retries if base_start <= h < min(start, end)]
    for height in retries:
        try:
            yield from _fetch_rpc_range(
                adapter,
                client,
                height,
                height + 1,
                census_conn=census_conn,
                btc_difficulty_only=args.btc_difficulty_only,
                stats=stats,
            )
        except ChildHeaderValidationError:
            raise
        except Exception as err:
            stats["fetch_errors"] += 1
            print(f"  [error] height {height}: {err}", file=sys.stderr)
            yield None, f"h={height}", height, True

    for bs in range(start, end, batch_size):
        be = min(bs + batch_size, end)
        try:
            items = _fetch_rpc_range(
                adapter,
                client,
                bs,
                be,
                census_conn=census_conn,
                btc_difficulty_only=args.btc_difficulty_only,
                stats=stats,
            )
        except ChildHeaderValidationError:
            raise
        except Exception as exc:
            print(
                f"  ! batch {bs}-{be} failed: {exc}; retrying height-by-height",
                file=sys.stderr,
            )
            items = []
            for height in range(bs, be):
                try:
                    items.extend(
                        _fetch_rpc_range(
                            adapter,
                            client,
                            height,
                            height + 1,
                            census_conn=census_conn,
                            btc_difficulty_only=args.btc_difficulty_only,
                            stats=stats,
                        )
                    )
                except ChildHeaderValidationError:
                    raise
                except Exception as err:
                    stats["fetch_errors"] += 1
                    print(f"  [error] height {height}: {err}", file=sys.stderr)
                    items.append((None, f"h={height}", height, True))
        yield from items


def _iter_blockbook_rows(
    adapter: SidecarChainAdapter,
    args: argparse.Namespace,
    census_conn: Mapping[bytes, ParentCommitment] | None,
    stats: dict[str, int],
    *,
    base_start: int,
    start: int,
    retry_heights: list[int] | None = None,
) -> Iterator[RowProgressItem]:
    bb = BlockbookClient(args.blockbook_url, args.rate)
    assert adapter.default_end is not None
    end = args.end if args.end is not None else adapter.default_end
    for height in _iter_height_sequence(base_start, start, end, retry_heights or []):
        stats["blocks"] += 1
        try:
            block_hash = bb.get_hash_for_height(height).strip().lower()
            raw_hex = bb.get_raw_block(block_hash)
        except Exception as exc:
            stats["fetch_errors"] += 1
            print(f"  [error] height {height}: {exc}", file=sys.stderr)
            yield None, f"h={height}", height, True
            continue
        row = decode_wire_block_for_sidecar(
            adapter,
            bytes.fromhex(raw_hex),
            census_conn=census_conn,
            btc_difficulty_only=args.btc_difficulty_only,
            stats=stats,
            expected_child_hash_display=block_hash,
        )
        yield row, f"h={height}", height, False


def _write_rows_to_handle(
    handle,
    rows_with_labels: Iterable[RowProgressItem],
    *,
    write_header: bool,
    stats: dict[str, int],
    max_rows: int,
    progress_interval: int,
    start_time: float,
    on_item: Callable[[int, int | None, bool], None] | None = None,
) -> None:
    writer = csv.DictWriter(handle, fieldnames=FIELDNAMES, lineterminator="\n")
    if write_header:
        writer.writeheader()
    for idx, (row, source_label, height, failed) in enumerate(
        rows_with_labels, start=1
    ):
        if row is not None:
            writer.writerow(row)
            stats["written"] += 1
        if on_item is not None:
            on_item(idx, height, failed)
        if max_rows and stats["written"] >= max_rows:
            break
        if (
            row is not None
            and progress_interval > 0
            and stats["written"] % progress_interval == 0
        ):
            elapsed = time.time() - start_time
            rate = stats["blocks"] / elapsed if elapsed else 0.0
            print(
                f"written={stats['written']:,} "
                f"auxpow={stats['auxpow']:,} "
                f"scanned={stats['blocks']:,} "
                f"rate={rate:,.0f} blk/s "
                f"source={source_label}",
                file=sys.stderr,
            )


def write_sidecar_rows(
    output_path: Path,
    rows_with_labels: Iterable[RowProgressItem],
    *,
    stats: dict[str, int],
    chain_key: str,
    resume: bool = False,
    base_start: int = 0,
    btc_difficulty_only: bool = False,
    census_db: str | None = None,
    initial_next_height: int = 0,
    initial_failed_heights: Iterable[int] = (),
    resume_csv_bytes: int | None = None,
    max_rows: int = 0,
    progress_interval: int = 50_000,
    t0: float | None = None,
) -> bool:
    """Write ``FIELDNAMES`` sidecar rows with explicit UTF-8 LF framing.

    Non-resume runs stage to a sibling temporary file, refuse partial replacement
    if ``fetch_errors > 0``, and atomically replace ``output_path`` while removing
    any stale resume checkpoint. ``--resume`` runs truncate ``output_path`` back
    to the last checkpointed byte offset, append rows, and flush
    ``<output>.resume.json`` periodically and in ``finally`` so interruptions or
    transient outages never duplicate or skip heights.
    """
    start_time = time.time() if t0 is None else t0
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if resume:
        append = resume_csv_bytes is not None
        if append and output_path.stat().st_size > resume_csv_bytes:
            os.truncate(output_path, resume_csv_bytes)
        mode = "a" if append else "w"

        with output_path.open(mode, encoding="utf-8", newline="\n") as handle:
            if not append:
                csv.DictWriter(
                    handle, fieldnames=FIELDNAMES, lineterminator="\n"
                ).writeheader()
            handle.flush()
            committed_csv_bytes = handle.tell()
            committed_next_height = initial_next_height
            committed_failed = set(initial_failed_heights)

            def persist_committed_checkpoint() -> None:
                os.fsync(handle.fileno())
                _save_resume_state(
                    output_path,
                    chain_key=chain_key,
                    start_height=base_start,
                    btc_difficulty_only=btc_difficulty_only,
                    census_db=census_db,
                    next_height=committed_next_height,
                    failed_heights=committed_failed,
                    csv_bytes=committed_csv_bytes,
                )

            def on_resume_item(idx: int, height: int | None, failed: bool) -> None:
                nonlocal committed_csv_bytes, committed_next_height, committed_failed
                handle.flush()
                new_bytes = handle.tell()
                new_next = (
                    max(committed_next_height, height + 1)
                    if height is not None
                    else committed_next_height
                )
                new_failed = set(committed_failed)
                if height is not None:
                    if failed:
                        new_failed.add(height)
                    else:
                        new_failed.discard(height)
                committed_csv_bytes, committed_next_height, committed_failed = (
                    new_bytes,
                    new_next,
                    new_failed,
                )
                if idx % 100 == 0:
                    persist_committed_checkpoint()

            if not append:
                persist_committed_checkpoint()

            try:
                _write_rows_to_handle(
                    handle,
                    rows_with_labels,
                    write_header=False,
                    stats=stats,
                    max_rows=max_rows,
                    progress_interval=progress_interval,
                    start_time=start_time,
                    on_item=on_resume_item,
                )
            finally:
                handle.flush()
                if handle.tell() > committed_csv_bytes:
                    handle.seek(committed_csv_bytes)
                    handle.truncate(committed_csv_bytes)
                    handle.flush()
                persist_committed_checkpoint()
        return True

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.",
        suffix=".tmp",
        dir=output_path.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            _write_rows_to_handle(
                handle,
                rows_with_labels,
                write_header=True,
                stats=stats,
                max_rows=max_rows,
                progress_interval=progress_interval,
                start_time=start_time,
            )
            handle.flush()
            os.fsync(handle.fileno())
        if stats["fetch_errors"] > 0:
            tmp_path.unlink(missing_ok=True)
            print(
                f"Refusing to publish partial sidecar {output_path} without --resume "
                f"({stats['fetch_errors']:,} fetch errors)",
                file=sys.stderr,
            )
            return False
        os.replace(tmp_path, output_path)
        _resume_checkpoint_path(output_path).unlink(missing_ok=True)
        return True
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def emit_sidecar(
    args: argparse.Namespace,
    *,
    rpc: RpcClient | None = None,
) -> int:
    """Emit the chain-ID inference sidecar CSV from the configured child-chain source."""
    adapter = SIDECAR_ADAPTERS[args.chain]
    output_path = (
        default_output_for_chain(args.chain)
        if args.output is None
        else Path(args.output).expanduser()
    )
    census_path = (
        None
        if args.no_census or args.census_db is None
        else Path(args.census_db).expanduser()
    )
    resolved_census = str(census_path.resolve()) if census_path is not None else None
    census_conn = connect_census(census_path)
    stats = _new_stats()
    t0 = time.time()
    resume = bool(getattr(args, "resume", False))
    base_start = 0
    resume_start = 0
    retry_heights: list[int] = []
    resume_csv_bytes: int | None = None

    if getattr(args, "blocks_dir", None):
        if resume:
            raise SystemExit("--resume applies only to --rpc-url and --blockbook-url")
        row_iter = _iter_blkdat_rows(adapter, args, census_conn, stats)
    elif getattr(args, "raw_blocks_file", None):
        if resume:
            raise SystemExit("--resume applies only to --rpc-url and --blockbook-url")
        row_iter = _iter_raw_file_rows(adapter, args, census_conn, stats)
    elif getattr(args, "blockbook_url", None):
        if adapter.rpc_mode != "blockbook":
            raise SystemExit(
                f"--blockbook-url is supported only for bitcoin-vault, not {adapter.key}"
            )
        base_start = adapter.default_start if args.start is None else args.start
        resume_start, retry_heights, resume_csv_bytes = (
            _load_resume_state(
                output_path,
                adapter.key,
                base_start,
                bool(args.btc_difficulty_only),
                resolved_census,
            )
            if resume
            else (base_start, [], None)
        )
        row_iter = _iter_blockbook_rows(
            adapter,
            args,
            census_conn,
            stats,
            base_start=base_start,
            start=resume_start,
            retry_heights=retry_heights,
        )
    elif getattr(args, "rpc_url", None) or rpc is not None:
        base_start = adapter.default_start if args.start is None else args.start
        resume_start, retry_heights, resume_csv_bytes = (
            _load_resume_state(
                output_path,
                adapter.key,
                base_start,
                bool(args.btc_difficulty_only),
                resolved_census,
            )
            if resume
            else (base_start, [], None)
        )
        row_iter = _iter_rpc_rows(
            adapter,
            args,
            census_conn,
            stats,
            base_start=base_start,
            start=resume_start,
            retry_heights=retry_heights,
            rpc=rpc,
        )
    else:
        raise SystemExit(
            "one of --blocks-dir, --rpc-url, --blockbook-url, or --raw-blocks-file is required"
        )

    published = write_sidecar_rows(
        output_path,
        row_iter,
        stats=stats,
        chain_key=adapter.key,
        resume=resume,
        base_start=base_start,
        btc_difficulty_only=bool(args.btc_difficulty_only),
        census_db=resolved_census,
        initial_next_height=resume_start,
        initial_failed_heights=retry_heights,
        resume_csv_bytes=resume_csv_bytes,
        max_rows=args.max_rows,
        progress_interval=args.progress_interval,
        t0=t0,
    )

    elapsed = time.time() - t0
    if published:
        print(f"Wrote {stats['written']:,} rows to {output_path}", file=sys.stderr)
    print(
        "Scanned "
        f"{stats['blocks']:,} blocks, {stats['auxpow']:,} AuxPoW, "
        f"{stats['parse_errors']:,} parse errors, "
        f"{stats['fetch_errors']:,} fetch errors in {elapsed:.1f}s",
        file=sys.stderr,
    )
    for skip_key in SKIP_COUNTER_KEYS:
        if stats[skip_key]:
            print(f"  {skip_key}: {stats[skip_key]:,}", file=sys.stderr)
    return 1 if stats["fetch_errors"] > 0 else 0


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``emit_auxpow_chainid_sidecar.py``."""
    parser = argparse.ArgumentParser(
        description="Emit AuxPoW chain-ID inference sidecar CSV across supported child chains"
    )
    parser.add_argument(
        "--chain",
        default="namecoin",
        choices=sorted(SIDECAR_ADAPTERS.keys()),
        help="Child chain adapter (Namecoin-family, multi-algo SHA-256d, RPC, or Blockbook)",
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--blocks-dir",
        help="Directory containing blk*.dat files",
    )
    source_group.add_argument(
        "--rpc-url",
        help="Child-chain JSON-RPC URL (use 'default' to select the chain's local default port)",
    )
    source_group.add_argument(
        "--blockbook-url",
        help="Blockbook REST base URL for Bitcoin Vault raw-block extraction",
    )
    source_group.add_argument(
        "--raw-blocks-file",
        help="Path to newline-delimited raw block hex or JSONL block records",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Sidecar CSV path (defaults to data/<chain>_auxpow_chainid_sidecar.csv)",
    )
    parser.add_argument(
        "--start",
        type=int,
        default=None,
        help="Inclusive start height for RPC/Blockbook scans (defaults to chain activation)",
    )
    parser.add_argument(
        "--end",
        type=int,
        default=None,
        help="Exclusive end height for RPC/Blockbook scans (defaults to chain tip + 1)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=100,
        help="JSON-RPC batch size for raw-hex RPC adapters",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume an --rpc-url or --blockbook-url scan from <output>.resume.json",
    )
    parser.add_argument("--rpc-user", default=None, help="Explicit JSON-RPC username")
    parser.add_argument("--rpc-pass", default=None, help="Explicit JSON-RPC password")
    parser.add_argument(
        "--rpc-cookie", default=None, help="Path to JSON-RPC .cookie file"
    )
    parser.add_argument(
        "--rpc-conf", default=None, help="Path to bitcoind-style .conf file"
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=1.0,
        help="Minimum seconds between Blockbook HTTP requests (default: 1.0)",
    )
    census_group = parser.add_mutually_exclusive_group()
    census_group.add_argument(
        "--census-db",
        type=Path,
        default=None,
        help=(
            "optional precomputed coinbase_mergemining_v1.db path; when omitted, "
            "parse the embedded parent coinbase"
        ),
    )
    census_group.add_argument(
        "--no-census",
        action="store_true",
        help=(
            "explicitly skip the optional census join (retained for compatibility; "
            "this is the default)"
        ),
    )
    parser.add_argument(
        "--self-target-pow-only",
        "--btc-difficulty-only",
        dest="btc_difficulty_only",
        action="store_true",
        help=(
            "Emit only parent headers whose hash meets their encoded nBits "
            "target; --btc-difficulty-only is retained as a legacy alias"
        ),
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=0,
        help="Stop after writing this many rows (0 = no limit)",
    )
    parser.add_argument(
        "--progress-interval",
        type=int,
        default=50_000,
        help="Rows between progress messages",
    )
    parser.add_argument(
        "--xor-key-hex",
        default=None,
        help="Explicit blk*.dat XOR key hex; defaults to blocks/xor.dat if present",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI args and run ``emit_sidecar``."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.rpc_url == "default":
        adapter = SIDECAR_ADAPTERS[args.chain]
        if not adapter.default_rpc_url:
            raise SystemExit(f"no default RPC URL configured for {adapter.key}")
        args.rpc_url = adapter.default_rpc_url
    return emit_sidecar(args)
