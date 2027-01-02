#!/usr/bin/env python3
"""Thin CLI wrapper for ``stale_blocks_analysis.auxpow_chainid_sidecar``."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from stale_blocks_analysis.auxpow_chainid_sidecar import (  # noqa: E402, F401
    CAUXPOW_PARSE_ERRORS,
    FIELDNAMES,
    SIDECAR_ADAPTERS,
    SidecarChainAdapter,
    _new_stats,
    build_arg_parser,
    connect_census,
    decode_elastos_block_for_sidecar,
    decode_json_block_for_sidecar,
    decode_wire_block_for_sidecar,
    default_output_for_chain,
    detect_xor_key,
    emit_sidecar,
    infer_row,
    main,
    parent_coinbase_outputs_hex,
    parent_coinbase_scriptsig,
    parse_auxpow_tail_for_sidecar,
    resolve_rpc_credentials,
    write_sidecar_rows,
)

if __name__ == "__main__":
    raise SystemExit(main())
