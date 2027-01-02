#!/usr/bin/env python3
"""Extract Bitcoin AuxPoW headers from the Syscoin blockchain.

Iterates Syscoin blocks from the first AuxPoW block (height 1973) to the chain
tip via ``getblock <hash> 1``, extracting the embedded Bitcoin parent block
header and coinbase transaction data from each merge-mined block.
"""

import os

from stale_blocks_analysis import extract_driver
from stale_blocks_analysis.auxpow_parse import parse_parent_header
from stale_blocks_analysis.bitcoin_binary import format_outputs_canonical
from stale_blocks_analysis.child_rpc import RpcClient
from stale_blocks_analysis.coinbase_markers import parse_bip34_height
from stale_blocks_analysis.config import CHAIN_SPECS
from stale_blocks_analysis.rpc_env import load_local_rpc_env, rpc_auth_from_env

load_local_rpc_env()

RPC_URL = os.environ.get("SYSCOIN_RPC_URL", "http://127.0.0.1:8370")

_SPEC = CHAIN_SPECS["syscoin"]
_STATS_KEYS = (
    "auxpow_blocks",
    "skipped_no_auxpow",
    "skipped_bad_header",
)

CSV_COLUMNS = [
    "sys_height",
    "btc_header_hash",
    "btc_prev_hash",
    "btc_time",
    "btc_bits",
    "btc_height",
    "coinbase_scriptsig_hex",
    "coinbase_outputs",
    "btc_header_hex",
]

_rpc = None


def rpc() -> RpcClient:
    """The Syscoin RPC client, built lazily so importing this module needs no creds."""
    global _rpc
    if _rpc is None:
        user, password = rpc_auth_from_env("SYSCOIN")
        _rpc = RpcClient(RPC_URL, user=user, password=password, timeout=120)
    return _rpc


def _fetch_params(block_hash: str) -> list:
    """``getblock <hash> 1``: verbosity 1 returns decoded JSON with ``auxpow``."""
    return [block_hash, 1]


def _process_block(
    height: int, _block_hash: str, block: object, stats: dict
) -> dict | None:
    """Build one Syscoin AuxPoW CSV row from decoded ``getblock`` JSON, or tally skip."""
    if not isinstance(block, dict):
        raise RuntimeError(
            f"getblock returned invalid block payload at height {height}: {block!r}"
        )
    auxpow = block.get("auxpow")
    if not isinstance(auxpow, dict) or not auxpow:
        stats["skipped_no_auxpow"] += 1
        return None

    parent_hex = auxpow.get("parentblock", "")
    parent_raw = b""
    if isinstance(parent_hex, str) and len(parent_hex) == 160:
        try:
            parent_raw = bytes.fromhex(parent_hex)
        except ValueError:
            parent_raw = b""
    if len(parent_raw) != 80:
        stats["skipped_bad_header"] += 1
        return None

    header = parse_parent_header(parent_raw)
    tx = auxpow.get("tx", {})
    vin = tx.get("vin", [])
    vout = tx.get("vout", [])

    scriptsig = vin[0].get("coinbase", "") if vin else ""
    try:
        btc_height = parse_bip34_height(bytes.fromhex(scriptsig))
    except ValueError:
        btc_height = None
    outputs = format_outputs_canonical(vout)

    stats["auxpow_blocks"] += 1
    return {
        "sys_height": height,
        "btc_header_hash": header["hash"],
        "btc_prev_hash": header["prev_hash"],
        "btc_time": header["time"],
        "btc_bits": header["bits_hex"],
        "btc_height": btc_height if btc_height is not None else "",
        "coinbase_scriptsig_hex": scriptsig,
        "coinbase_outputs": outputs,
        "btc_header_hex": parent_hex,
    }


def main(argv: list[str] | None = None) -> None:
    """Keep Syscoin's decoded-JSON block parser and delegate CLI lifecycle."""
    extract_driver.run_standard_extractor_cli(
        argv,
        _SPEC,
        rpc=rpc,
        stats_keys=_STATS_KEYS,
        block_fetch_params=_fetch_params,
        csv_columns=CSV_COLUMNS,
        process_block=_process_block,
        description="Extract Bitcoin AuxPoW from Syscoin",
    )


if __name__ == "__main__":
    main()
