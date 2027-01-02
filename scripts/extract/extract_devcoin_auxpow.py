#!/usr/bin/env python3
"""Extract Bitcoin AuxPoW headers from the Devcoin blockchain.

Devcoin's deployed ``getblock`` RPC does not serialize a decoded ``auxpow`` JSON
object: the Syscoin-derived codebase stores AuxPoW on disk, while ``blockToJSON``
omits it. Fetch raw block hex (``getblock <hash> 0``) and parse the embedded
``CAuxPow`` structure in Python using the standard Namecoin binary layout.
"""

import os

from stale_blocks_analysis import extract_driver
from stale_blocks_analysis.auxpow_parse import VERSION_AUXPOW
from stale_blocks_analysis.child_rpc import RpcClient
from stale_blocks_analysis.config import CHAIN_SPECS
from stale_blocks_analysis.rpc_env import load_local_rpc_env, rpc_auth_from_env

load_local_rpc_env()

RPC_URL = os.environ.get("DEVCOIN_RPC_URL", "http://127.0.0.1:52332")

_SPEC = CHAIN_SPECS["devcoin"]
_STATS_KEYS = (
    "auxpow_blocks",
    "skipped_empty",
    "skipped_short",
    "skipped_no_auxpow_flag",
    "skipped_parse_error",
)

_rpc = None


def rpc() -> RpcClient:
    """The Devcoin RPC client, built lazily so importing this module needs no creds."""
    global _rpc
    if _rpc is None:
        user, password = rpc_auth_from_env("DEVCOIN")
        _rpc = RpcClient(RPC_URL, user=user, password=password, timeout=120)
    return _rpc


def _fetch_params(block_hash: str) -> list:
    """``getblock <hash> 0``: numeric verbosity 0 returns raw block hex on Devcoin Core."""
    return [block_hash, 0]


def _gate(version: int, stats: dict) -> bool:
    """Keep only AuxPoW-flagged blocks."""
    if not (version & VERSION_AUXPOW):
        stats["skipped_no_auxpow_flag"] += 1
        return False
    return True


def main(argv: list[str] | None = None) -> None:
    """Keep the Devcoin AuxPoW-flag gate and delegate CLI lifecycle."""
    extract_driver.run_standard_extractor_cli(
        argv,
        _SPEC,
        rpc=rpc,
        gate=_gate,
        stats_keys=_STATS_KEYS,
        block_fetch_params=_fetch_params,
        description="Extract Bitcoin AuxPoW from Devcoin",
    )


if __name__ == "__main__":
    main()
