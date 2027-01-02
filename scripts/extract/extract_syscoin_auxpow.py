#!/usr/bin/env python3
"""
Extract Bitcoin AuxPoW headers from the Syscoin blockchain.

Iterates all Syscoin blocks from the first AuxPoW block (height 1973)
to the chain tip, extracting the embedded Bitcoin parent block header
and coinbase transaction data from each merge-mined block.

Output: CSV with one row per Syscoin AuxPoW block containing the
Bitcoin parent header fields and coinbase data for pool identification.
"""

import argparse
import csv
import os
import time
from pathlib import Path

# Repo `src/` is on sys.path when installed via `pip install -e .`; these
# shared modules are pure-stdlib and safe to import on the archival host.
from stale_blocks_analysis import extract_driver
from stale_blocks_analysis.auxpow_parse import parse_parent_header
from stale_blocks_analysis.bitcoin_binary import format_outputs_canonical
from stale_blocks_analysis.child_rpc import RpcClient
from stale_blocks_analysis.coinbase_markers import parse_bip34_height
from stale_blocks_analysis.rpc_env import load_local_rpc_env, rpc_auth_from_env

load_local_rpc_env()

# --- Configuration ---
RPC_URL = os.environ.get("SYSCOIN_RPC_URL", "http://127.0.0.1:8370")

FIRST_AUXPOW_HEIGHT = 1973
BATCH_SIZE = 100
PROGRESS_INTERVAL = 10_000  # Print progress every N blocks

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


def get_chain_tip() -> int:
    """Get the current Syscoin chain tip height."""
    return extract_driver.get_chain_tip(rpc())


def _fetch_range(start: int, end: int) -> list[dict]:
    """Batch ``getblockhash`` and ``getblock <hash> 1`` for heights ``[start, end)``."""
    client = rpc()
    hash_calls = [
        {"jsonrpc": "1.0", "id": i, "method": "getblockhash", "params": [h]}
        for i, h in enumerate(range(start, end))
    ]
    hashes = extract_driver.checked_batch_results(
        client, hash_calls, method="getblockhash", start_height=start
    )
    for j, block_hash in enumerate(hashes):
        if not isinstance(block_hash, str) or not block_hash:
            raise RuntimeError(
                f"getblockhash returned invalid hash at height {start + j}: {block_hash!r}"
            )

    block_calls = [
        {"jsonrpc": "1.0", "id": i, "method": "getblock", "params": [h, 1]}
        for i, h in enumerate(hashes)
    ]
    blocks = extract_driver.checked_batch_results(
        client, block_calls, method="getblock", start_height=start
    )
    for j, block in enumerate(blocks):
        if not isinstance(block, dict):
            raise RuntimeError(
                f"getblock returned invalid block payload at height {start + j}: {block!r}"
            )
    return blocks


def _process_range(
    start: int, blocks: list[dict], writer: csv.DictWriter, stats: dict
) -> None:
    """Write AuxPoW rows for fetched Syscoin blocks and tally every height once."""
    for i, block in enumerate(blocks):
        height = start + i
        auxpow = block.get("auxpow")

        if not isinstance(auxpow, dict) or not auxpow:
            stats["skipped_no_auxpow"] += 1
            continue

        parent_hex = auxpow.get("parentblock", "")
        parent_raw = b""
        if isinstance(parent_hex, str) and len(parent_hex) == 160:
            try:
                parent_raw = bytes.fromhex(parent_hex)
            except ValueError:
                parent_raw = b""
        if len(parent_raw) != 80:
            stats["skipped_bad_header"] += 1
            continue

        header = parse_parent_header(parent_raw)

        tx = auxpow.get("tx")
        if not isinstance(tx, dict):
            tx = {}
        vin = tx.get("vin")
        if not isinstance(vin, list):
            vin = []
        vout = tx.get("vout")
        if not isinstance(vout, list):
            vout = []

        first_vin = vin[0] if vin and isinstance(vin[0], dict) else {}
        raw_scriptsig = first_vin.get("coinbase", "")
        scriptsig = raw_scriptsig if isinstance(raw_scriptsig, str) else ""
        try:
            btc_height = parse_bip34_height(bytes.fromhex(scriptsig))
        except ValueError:
            btc_height = None
        outputs = format_outputs_canonical(vout)

        writer.writerow(
            {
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
        )
        stats["auxpow_blocks"] += 1


def extract_range(start: int, end: int, writer: csv.DictWriter, stats: dict) -> None:
    """Extract AuxPoW data for a range of Syscoin block heights."""
    blocks = _fetch_range(start, end)
    _process_range(start, blocks, writer, stats)


def main(argv: list[str] | None = None) -> None:
    """Parse CLI args, extract Syscoin's AuxPoW range in batches, and
    write the output CSV.

    Resolves ``--end`` to the current chain tip when omitted, resumes from
    the last recorded height in an existing output file when ``--resume``
    is set, retries a failed RPC batch one height at a time (aborting if an
    individual height retry fails), and reconciles per-height bucket totals.
    """
    parser = argparse.ArgumentParser(description="Extract Bitcoin AuxPoW from Syscoin")
    parser.add_argument(
        "--start", type=int, default=FIRST_AUXPOW_HEIGHT, help="Start height"
    )
    parser.add_argument("--end", type=int, default=None, help="End height (exclusive)")
    parser.add_argument(
        "--output",
        type=str,
        default="data/syscoin_auxpow_raw.csv",
        help="Output CSV path",
    )
    parser.add_argument(
        "--batch-size", type=int, default=BATCH_SIZE, help="RPC batch size"
    )
    parser.add_argument(
        "--resume", action="store_true", help="Resume from last line of existing output"
    )
    args = parser.parse_args(argv)

    if args.end is None:
        args.end = get_chain_tip() + 1
        print(f"Chain tip: {args.end - 1}")

    start = args.start
    out_path = Path(args.output)
    if args.resume and out_path.exists():
        if out_path.stat().st_size > 0:
            extract_driver.validate_append_schema(out_path, CSV_COLUMNS)
        resumed = extract_driver.resume_start(out_path, "sys_height", args.start)
        if resumed > args.start:
            start = resumed
            print(f"Resuming from height {start}")

    total = args.end - start
    print(f"Extracting AuxPoW: heights {start} to {args.end - 1} ({total:,} blocks)")

    stats = {"auxpow_blocks": 0, "skipped_no_auxpow": 0, "skipped_bad_header": 0}
    initial_total = sum(stats.values())
    mode = "a" if args.resume and out_path.exists() and start > args.start else "w"
    if mode == "a":
        extract_driver.validate_append_schema(out_path, CSV_COLUMNS)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, mode, newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        if mode == "w":
            writer.writeheader()

        t_start = time.time()
        processed = 0

        for batch_start in range(start, args.end, args.batch_size):
            batch_end = min(batch_start + args.batch_size, args.end)

            try:
                blocks = _fetch_range(batch_start, batch_end)
            except Exception as e:
                print(f"\nError at heights {batch_start}-{batch_end}: {e}")
                print("Retrying individually...")
                for h in range(batch_start, batch_end):
                    extract_range(h, h + 1, writer, stats)
            else:
                _process_range(batch_start, blocks, writer, stats)

            processed += batch_end - batch_start

            if processed % PROGRESS_INTERVAL < args.batch_size:
                elapsed = time.time() - t_start
                rate = processed / elapsed if elapsed > 0 else 0
                eta = (total - processed) / rate if rate > 0 else 0
                pct = processed / total * 100
                print(
                    f"  {processed:>10,}/{total:,} ({pct:5.1f}%) | "
                    f"{rate:,.0f} blocks/s | "
                    f"AuxPoW: {stats['auxpow_blocks']:,} | "
                    f"ETA: {eta / 60:.0f}m",
                    flush=True,
                )
                f.flush()

    extract_driver.reconcile_height_stats(
        stats, initial_total=initial_total, start=start, end=args.end
    )
    elapsed = time.time() - t_start
    print(f"\nDone in {elapsed / 60:.1f} minutes")
    print(f"  AuxPoW blocks extracted: {stats['auxpow_blocks']:,}")
    print(f"  Skipped (no AuxPoW):     {stats['skipped_no_auxpow']:,}")
    print(f"  Skipped (bad header):    {stats['skipped_bad_header']:,}")
    print(f"  Output: {args.output}")


if __name__ == "__main__":
    main()
