"""Batched-RPC driver for Bitcoin-family AuxPoW extractors.

``run_extraction`` owns the height loop (raw-hex by default, or a custom
``process_block`` callback for decoded-JSON RPCs); ``run_standard_extractor_cli``
owns the thin CLI. The version gate (or JSON block parser) and child-RPC
construction stay in the wrapper. Stdlib plus intra-package helpers only; the
caller supplies the ``RpcClient``.
"""

from __future__ import annotations

import argparse
import csv
import os
import struct
import time
from pathlib import Path
from typing import Callable, Sequence

from .auxpow_parse import (
    VERSION_AUXPOW,
    parse_child_header,
    parse_coinbase_height,
    parse_parent_header,
    read_auxpow,
    standard_auxpow_extraction_columns,
)
from .bitcoin_binary import format_outputs_canonical
from .config import PROJECT_ROOT, ChainSpec

# gate(version, stats) -> True to keep parsing the block, False to skip it.
# A gate that returns False is responsible for tallying its own skip reason
# into ``stats`` (e.g. ``stats["skipped_non_sha256d"] += 1``) so the final
# per-key summary stays chain-specific without the driver knowing the
# per-chain vocabulary.
BlockGate = Callable[[int, dict], bool]

# parse_row(height, auxpow, child_fields) -> the CSV row dict for a block that passed the
# gate and parsed as a CAuxPow. ``auxpow`` is the dict returned by
# ``auxpow_parse.read_auxpow`` (carries ``coinbase_tx`` and
# ``parent_header_raw``). For a row that passes the gate and AuxPoW parse,
# ``child_fields`` is authenticated against the independently fetched child
# block hash before the callback runs.
RowParser = Callable[[int, dict, dict], dict]

# process_block(height, block_hash, payload, stats) -> CSV row dict or None.
# Returning None means the callback tallied its own skip bucket into ``stats``.
BlockProcessor = Callable[[int, str, object, dict], dict | None]

AUXPOW_FLAG_STATS_KEYS = (
    "auxpow_blocks",
    "skipped_empty",
    "skipped_short",
    "skipped_no_auxpow_flag",
    "skipped_parse_error",
)


def auxpow_flag_gate(version: int, stats: dict) -> bool:
    """Keep only blocks setting ``VERSION_AUXPOW``; tally ``skipped_no_auxpow_flag``."""
    if not (version & VERSION_AUXPOW):
        stats["skipped_no_auxpow_flag"] += 1
        return False
    return True


def _default_block_fetch_params(block_hash: str) -> list:
    """Default second-batch RPC params: ``getblock <hash> false`` (raw hex)."""
    return [block_hash, False]


def checked_batch_results(
    rpc,
    calls: list[dict],
    *,
    method: str,
    start_height: int | None = None,
) -> list:
    """Validate batch count, call IDs, and per-item RPC errors; return ordered results."""
    if not calls:
        return []
    responses = rpc.batch(calls)
    if not isinstance(responses, list):
        raise RuntimeError(
            f"{method} batch count mismatch: sent {len(calls)} calls, got {type(responses).__name__}"
        )
    if any(not isinstance(item, dict) for item in responses):
        raise RuntimeError(f"{method} batch response contains malformed item")

    expected_ids = {call["id"] for call in calls}
    if (
        len(responses) != len(calls)
        or any("id" not in item for item in responses)
        or {item["id"] for item in responses} != expected_ids
    ):
        for item in responses:
            if item.get("error") is not None:
                raise RuntimeError(f"{method} failed: {item['error']}")
        if len(responses) != len(calls):
            raise RuntimeError(
                f"{method} batch count mismatch: sent {len(calls)} calls, got {len(responses)}"
            )
        if any("id" not in item for item in responses):
            raise RuntimeError(f"{method} batch response contains malformed item")
        raise RuntimeError(
            f"{method} batch response IDs do not match requested call IDs"
        )

    ordered = sorted(responses, key=lambda x: x["id"])
    for j, item in enumerate(ordered):
        if item.get("error") is not None:
            if start_height is None:
                raise RuntimeError(f"{method} failed: {item['error']}")
            raise RuntimeError(
                f"{method} failed at height {start_height + j}: {item['error']}"
            )
        if "result" not in item:
            if start_height is None:
                raise RuntimeError(f"{method} batch response missing result")
            raise RuntimeError(
                f"{method} batch response missing result at height {start_height + j}"
            )
    return [item["result"] for item in ordered]


def fetch_block_hashes(rpc, start: int, end: int) -> list[str]:
    """Batch ``getblockhash`` for heights ``[start, end)`` and require non-empty strings."""
    hash_calls = [
        {"jsonrpc": "1.0", "id": i, "method": "getblockhash", "params": [h]}
        for i, h in enumerate(range(start, end))
    ]
    hashes = checked_batch_results(
        rpc, hash_calls, method="getblockhash", start_height=start
    )
    for j, block_hash in enumerate(hashes):
        if not isinstance(block_hash, str) or not block_hash:
            raise RuntimeError(
                f"getblockhash returned invalid hash at height {start + j}: {block_hash!r}"
            )
    return hashes


def reconcile_height_stats(
    stats: dict, *, start: int, end: int, initial_total: int = 0
) -> None:
    """Require net height tallies across ``stats`` to equal ``max(0, end - start)``."""
    expected = max(0, end - start)
    tallied = sum(stats.values()) - initial_total
    if tallied != expected:
        raise RuntimeError(
            f"height accounting mismatch over [{start}, {end}): "
            f"tallied {tallied} heights across {stats}, expected {expected}"
        )


def get_chain_tip(rpc) -> int:
    """Tip height from one ``getblockcount`` batch."""
    tip = checked_batch_results(
        rpc,
        [{"jsonrpc": "1.0", "id": 0, "method": "getblockcount", "params": []}],
        method="getblockcount",
    )[0]
    if not isinstance(tip, int) or isinstance(tip, bool):
        raise RuntimeError(f"getblockcount returned invalid tip height: {tip!r}")
    return tip


def resume_start(output_path: Path, height_column: str, default_start: int) -> int:
    """One past the last recorded height. A missing file, empty file, or header row returns ``default_start``."""
    if not output_path.is_file():
        return default_start
    with output_path.open(newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header:
            return default_start
        last_row = None
        for row in reader:
            if row:
                last_row = row
    if last_row is not None and last_row[0] != height_column:
        return int(last_row[0]) + 1
    return default_start


def validate_append_schema(output_path: Path, csv_columns: list[str]) -> None:
    """Require an existing extraction CSV to use ``csv_columns`` exactly."""
    if not output_path.is_file():
        raise ValueError(f"cannot resume missing extraction CSV: {output_path}")
    with output_path.open(newline="") as existing:
        existing_header = next(csv.reader(existing), None)
    if existing_header != csv_columns:
        raise ValueError(
            f"cannot resume {output_path}: existing CSV header does not match "
            "the current extraction schema; rerun without --resume"
        )


def run_extraction(
    *,
    rpc,
    start: int,
    end: int,
    batch_size: int,
    output_path: Path,
    csv_columns: list,
    gate: BlockGate | None = None,
    parse_row: RowParser | None = None,
    stats: dict,
    append: bool,
    block_fetch_method: str = "getblock",
    block_fetch_params: Callable[[str], list] = _default_block_fetch_params,
    process_block: BlockProcessor | None = None,
    progress_extra: tuple | None = None,
    progress_interval: int = 10_000,
) -> dict:
    """Batch ``getblockhash``, then the block fetch.

    By default, parses raw-hex blocks using ``gate`` and ``parse_row`` (empty
    and short results are skipped; a malformed AuxPoW is ``skipped_parse_error``;
    passing blocks authenticate the child header). Decoded-JSON extractors may
    supply ``process_block`` instead. A failed RPC batch is retried one height
    at a time; a height that fails its individual retry aborts the extraction.
    Append mode requires the existing header to match ``csv_columns``, and net
    height tallies across ``stats`` must reconcile to ``end - start``.
    """
    if batch_size <= 0:
        raise ValueError(f"batch_size must be positive, got {batch_size}")
    if process_block is None:
        if gate is None or parse_row is None:
            raise ValueError(
                "run_extraction requires gate and parse_row when process_block is omitted"
            )

        def _raw_hex_process_block(
            height: int, block_hash: str, hx: object, block_stats: dict
        ) -> dict | None:
            if not isinstance(hx, str):
                raise RuntimeError(
                    f"{block_fetch_method} returned non-string block payload at height {height}: {type(hx).__name__}"
                )
            if not hx:
                block_stats["skipped_empty"] += 1
                return None
            raw = bytes.fromhex(hx)
            if len(raw) < 80:
                block_stats["skipped_short"] += 1
                return None
            version = struct.unpack_from("<i", raw, 0)[0]
            if not gate(version, block_stats):
                return None
            try:
                auxpow, _ = read_auxpow(raw, 80)
            except (IndexError, struct.error, ValueError):
                block_stats["skipped_parse_error"] += 1
                return None

            child_fields = parse_child_header(
                raw[:80], expected_hash_display=block_hash
            )
            row = parse_row(height, auxpow, child_fields)
            block_stats["auxpow_blocks"] += 1
            return row

        block_processor: BlockProcessor = _raw_hex_process_block
    else:
        block_processor = process_block

    mode = "a" if append else "w"
    if append:
        validate_append_schema(output_path, csv_columns)
    initial_total = sum(stats.values())

    def fetch_range(bs: int, be: int) -> tuple[list[str], list]:
        hashes = fetch_block_hashes(rpc, bs, be)
        block_calls = [
            {
                "jsonrpc": "1.0",
                "id": i,
                "method": block_fetch_method,
                "params": block_fetch_params(h),
            }
            for i, h in enumerate(hashes)
        ]
        payloads = checked_batch_results(
            rpc, block_calls, method=block_fetch_method, start_height=bs
        )
        return hashes, payloads

    def process_range(bs: int, hashes: list[str], payloads: list) -> None:
        for i, payload in enumerate(payloads):
            row = block_processor(bs + i, hashes[i], payload, stats)
            if row is not None:
                writer.writerow(row)

    total = end - start
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, mode, newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        if mode == "w":
            writer.writeheader()
        t0 = time.time()
        processed = 0
        for bs in range(start, end, batch_size):
            be = min(bs + batch_size, end)
            try:
                hashes, payloads = fetch_range(bs, be)
            except Exception as e:
                print(f"\n  ! batch {bs}-{be} failed: {e}; retrying individually")
                for h in range(bs, be):
                    h_hashes, h_payloads = fetch_range(h, h + 1)
                    process_range(h, h_hashes, h_payloads)
            else:
                process_range(bs, hashes, payloads)
            processed += be - bs
            if processed % progress_interval < batch_size:
                elapsed = time.time() - t0
                rate = processed / elapsed if elapsed else 0
                eta = (total - processed) / rate if rate else 0
                pct = processed / total * 100
                extra = ""
                if progress_extra is not None:
                    label, key = progress_extra
                    extra = f"{label}={stats[key]:,} | "
                print(
                    f"  {processed:>10,}/{total:,} ({pct:5.1f}%) | "
                    f"{rate:,.0f} blk/s | auxpow={stats['auxpow_blocks']:,} | "
                    f"{extra}eta={eta / 60:.0f}m",
                    flush=True,
                )
                f.flush()

    reconcile_height_stats(stats, initial_total=initial_total, start=start, end=end)
    elapsed = time.time() - t0
    print(f"\nDone in {elapsed / 60:.1f}m")
    for k, v in stats.items():
        print(f"  {k}: {v:,}")
    print(f"  output: {output_path}")
    return stats


def standard_auxpow_parse_row(
    height_column: str, height: int, auxpow: dict, child_fields: dict
) -> dict:
    """Build one standard raw-hex AuxPoW CSV row keyed by ``height_column``."""
    parent = parse_parent_header(auxpow["parent_header_raw"])
    tx = auxpow["coinbase_tx"]
    scriptsig = tx["vin"][0]["scriptsig"] if tx["vin"] else b""
    btc_height = parse_coinbase_height(scriptsig)
    return {
        height_column: height,
        **child_fields,
        "btc_header_hash": parent["hash"],
        "btc_prev_hash": parent["prev_hash"],
        "btc_time": parent["time"],
        "btc_bits": parent["bits_hex"],
        "btc_height": btc_height if btc_height is not None else "",
        "coinbase_scriptsig_hex": scriptsig.hex(),
        "coinbase_outputs": format_outputs_canonical(tx["vout"]),
        "btc_header_hex": parent["header_hex"],
    }


def _rpc_client(rpc):
    """A factory runs after argparse, so ``--help`` does not construct RPC. A client is recognised by ``batch``."""
    if callable(rpc) and not hasattr(rpc, "batch"):
        return rpc()
    return rpc


def run_standard_extractor_cli(
    argv: list[str] | None,
    spec: ChainSpec,
    *,
    rpc,
    gate: BlockGate | None = None,
    stats_keys: Sequence[str],
    block_fetch_method: str = "getblock",
    block_fetch_params: Callable[[str], list] = _default_block_fetch_params,
    csv_columns: list[str] | None = None,
    process_block: BlockProcessor | None = None,
    progress_extra: tuple | None = None,
    progress_interval: int = 10_000,
    batch_size: int = 100,
    description: str | None = None,
    scan_prefix: str = "Extracting AuxPoW",
) -> None:
    """Thin extractor CLI. Does not build an ``RpcClient`` or read child-chain env.

    ``stats_keys`` is the insertion-order tuple the wrapper prints. A height
    that fails its individual retry aborts ``run_extraction``.
    """
    if spec.activation_height is None:
        raise ValueError(
            f"{spec.key} has no activation_height; run_standard_extractor_cli "
            "requires a numeric --start default"
        )

    parser = argparse.ArgumentParser(
        description=description or f"Extract BTC AuxPoW from {spec.display_name}"
    )
    parser.add_argument("--start", type=int, default=spec.activation_height)
    parser.add_argument("--end", type=int, default=None, help="Exclusive")
    parser.add_argument(
        "--output", default=os.path.relpath(spec.input_csv, PROJECT_ROOT)
    )
    parser.add_argument("--batch-size", type=int, default=batch_size)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    rpc = _rpc_client(rpc)

    if args.end is None:
        args.end = get_chain_tip(rpc) + 1
        print(f"Chain tip: {args.end - 1}")

    start = args.start
    out_path = Path(args.output)
    has_existing = args.resume and out_path.is_file() and out_path.stat().st_size > 0
    if has_existing:
        resumed = resume_start(out_path, spec.height_column, args.start)
        if resumed > args.start:
            start = resumed
            print(f"Resuming from height {start}")

    total = max(0, args.end - start)
    print(f"{scan_prefix}: {start:,} → {args.end - 1:,} ({total:,} blocks)")

    stats = {key: 0 for key in stats_keys}
    append = has_existing
    columns = (
        list(csv_columns)
        if csv_columns is not None
        else standard_auxpow_extraction_columns(spec.height_column)
    )

    parse_row: RowParser | None = None
    if process_block is None:

        def _parse_row(height: int, auxpow: dict, child_fields: dict) -> dict:
            return standard_auxpow_parse_row(
                spec.height_column, height, auxpow, child_fields
            )

        parse_row = _parse_row

    extra_kwargs = {"process_block": process_block} if process_block is not None else {}
    run_extraction(
        rpc=rpc,
        start=start,
        end=args.end,
        batch_size=args.batch_size,
        output_path=out_path,
        csv_columns=columns,
        gate=gate,
        parse_row=parse_row,
        stats=stats,
        append=append,
        block_fetch_method=block_fetch_method,
        block_fetch_params=block_fetch_params,
        progress_extra=progress_extra,
        progress_interval=progress_interval,
        **extra_kwargs,
    )
