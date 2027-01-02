# Changelog

## Unreleased

Declare per-chain `coinbase_outputs` acquisition provenance
(`coinbase_outputs_provenance`: `script`, `child_decoded`, or
`child_decoded_filtered`) and retained legacy `OP_RETURN` label allowances
(`allow_legacy_op_return_label`) on `ChainSpec`, deriving
`FILTERED_ACQUISITION_CHAINS` and `CHILD_DECODED_ACQUISITION_CHAINS` in
`coinbase_output_claims` from `CHAIN_SPECS` and replacing filename substring
matching in `scripts/analysis/validate_coinbase_outputs.py` with exact resolved
`spec.validated_csv` comparisons. Normalize `coinbase_outputs` at the
chain-aware classifier boundary (`run_classifier`, `write_classifier_outputs`,
and direct callers for Elastos, Geistgeld, Groupcoin, and CoiledCoin) across
canonical, stale, unknown, validated, error-block, near, and all-valid splits
while preserving empty cells and weak `pkh(...)` recipient claims on
child-decoded chains.

Move child-side AuxPoW chain-ID sidecar acquisition, decoding, and checkpointing
into `src/stale_blocks_analysis/auxpow_chainid_sidecar.py` (leaving
`scripts/reports/emit_auxpow_chainid_sidecar.py` as a thin CLI wrapper) and
extend it beyond the Namecoin `blk*.dat` family with multi-algo SHA-256d
adapters (`myriadcoin`, `argentum`, and `bitmark`, gating algorithm bits before
80-byte pure-header slicing so Bitmark non-SHA-256d/Equihash headers are skipped
cleanly), RPC and raw-blob adapters (`syscoin` across both pre-NEVM `0x10000104`
and BIP9 `0x20100180` eras with historical chain-2 ID `4096` candidate matching,
`terracoin`, `emercoin` with its JSON PoS filter, `doichain`, `unobtanium`,
`fractal` rejecting `0x2026` `CIndexerProof`, `elcash`, and `elastos`
authenticating its 84-byte `BaseHeader` and display-order chain-merkle leaf),
and Blockbook/raw-hex support for `bitcoin-vault` (`FAKE_AUXPOW_PREFORK_BLOCKS`
excluded), with batch-to-single-height RPC fallback and crash-consistent
`--resume` checkpointing. Fix `--self-target-pow-only` to pass internal-order
parent digest bytes to `hash_meets_btc_difficulty` and write sidecar CSVs
atomically with LF line endings.

Migrate `scripts/extract/extract_devcoin_auxpow.py`,
`scripts/extract/extract_ixcoin_auxpow.py`, and
`scripts/extract/extract_syscoin_auxpow.py` onto
`extract_driver.run_standard_extractor_cli` so failed batch and per-height RPC
retries abort non-zero instead of tallying skips into partial or header-only
CSVs. Extend `extract_driver` with optional `process_block` and `csv_columns`
hooks for decoded-JSON extractors, separate RPC batch fetches from row parsing
during retries, preserve existing CSV rows on boundary `--resume` runs with
`validate_append_schema`, fix Syscoin's malformed-`parentblock` double
counting, and assert via `reconcile_height_stats` that scanned heights equal
written plus skipped buckets.

Harden RPC batch and error handling, coinbase marker parsing, pool attribution
and Monitor normalization across the shared pipeline. Reject mismatched JSON-RPC
batch counts or IDs in `BtcRpc.batch`, fail closed on non-`-5` RPC errors in
`fetch_mainchain_status` and per-item RPC errors in `extract_driver`, and add
truncation bounds checks across `auxpow_parse`. Reject duplicate `fabe6d6d`
commitments, parse multi-push `OP_RETURN` payloads, and mask the full 44-byte
AuxPoW span while classifying truncated VCash and RSK commitments in the
`coinbase_markers` census helpers. Support 32-byte witness v0 P2WSH and v1 P2TR
payout scripts and longest-first runtime tag ordering in `pool_identification`,
remove import-time directory creation from `attribution`, enforce the
error-catalogue exclusion gate in `hathor_classify` and the `UNKNOWN:` Phase-3
abort gate in `write_classifier_outputs`, exclude ROD `PowData` synthetic
parents from strict BIP34 height evidence in relevance classification, sum
`publication_exclusions` across split Monitor sources, and hydrate blank
canonical Bitcoin heights from committed canonical companions. Reconcile
published counts, 28-chain chronological positions, Qbit canonical companion
inventory documentation and the offline vs transient `time-too-new`
(`BLOCK_TIME_FUTURE`) classification boundary for the 19 forward-dated Braiins
Namecoin stales.

Add hardened Terracoin and Qbit live profiles with read-only roots/configs,
no capabilities, blocks-only operation and bounded resources. Isolate their
outbound connections from private infrastructure through dedicated bridges and
an owned host nft policy. Preserve archival flags and document sequential
backup, monitoring acceptance and scoped recovery.

Update the live-node build defaults to Namecoin 32.0, Syscoin 5.1.2, Elastos 1.0.3,
RSKj 9.0.4 and Fractal 0.4.0. Pin the Fractal archive hash, refresh its
runtime base and RSK's Java security package, and allow explicit RSK JAR
and Elastos image selections for retained runtimes. Document release
verification limits and the backup-first sequence for authorised live upgrades.
Build Namecoin from its pinned signed source release and gate the image on
unit and focused AuxPoW/name functional tests.

Add [`docs/historical-events.md`](docs/historical-events.md) connecting the
published merge-mining evidence to the July 2015 BIP66 forks (four
`consensus_invalid_parent` descendants across 13 child observations, three
retained I0coin empty-block coinbases, and three direct version-2 error blocks
later that month) and to 0xB10C's December 2024 / March 2025 invalid-job
predecessors (`873,558`, `874,036`, `875,589`, and `885,796`).

Advance the `stale-blocks` pin from
`7f1e932ccab2673d3177db06f1c673040272d780` to
`56f0f18eb8086c8b818d3534674aa60d7be325b2`. The newer census adds 261 headers
and removes the two proved-P2SH-failure headers at 184,797 and 188,971.
Effective upstream rows rise from 3,927 to 4,186. Per-chain overlap is
unchanged, and the nine upstream-absent contribution rows and zero header
fills remain.

Add a WLC/Solidar roster entry (`docs/chains/solidar.md`) and the
`node-infra/solidar/` workspace. The entry records two authenticated AuxPoW
proofs (children 11,418 and 20,357, `near` parents of canonical Bitcoin
360,468 and 368,655), a 2015 explorer height index for 0–23,508 (gap at
19,860), checkpoint hashes through 131,690, and a truncated 2016-12-15
header at child 74,758 (chain ID `0x5588`). No loader, validated CSV,
`CHAIN_SPECS` entry, or Monitor wiring. The node builds pinned
`wincev/SOLIDAR` 0.8.9.0 on `debian:stretch`. No peer answered 55889 on
2026-10-03 or 2026-10-20.

Admit Namecoin-witnessed AntPool blocks 494,933 and 544,568 to the error-block
catalogue (`bad-cb-amount`) via retained full-block body evidence from
`bitcoin-data/invalid-blocks` PR #34 (updating `invalid-blocks` in
`data-sources.tsv` to `dddba8ea744ceb155a486acead04e330d25740a4`), removing them
from `data/validated-stales/namecoin_validated_stales.csv` and refreshing the
committed Monitor evidence and novelty report. Expand `TEMPLATE_PRODUCER_MAP`
in `template_producers` with the remaining `AntPool & friends` proxy-pool rows
directly measured in 0xB10C's Stratum studies (`Ultimus Pool`, `Braiins Pool`,
`Rawpool`), and document in
`docs/pool-attribution.md` and `docs/chains/rsk.md` how coinbase-wins
precedence resolves RSK `0xcf5072f792246690c75c63638e3d98bb2554ff2c` (including
875,589 to `AntPool`).

Correct the Fractal child hash for error parent 957,780 to the exact internal
byte order of the native block hash, preserving the other publication fields.

Preserve each Huntercoin, Xaya, Qbit, and Lyncoin adapter's parsing, index
guards, proof targets, first-failure order and errors, including Lyncoin's
height and mismatch context. Keep non-coinbase control handling and the
existing available-evidence scope unchanged.

Authenticate upstream-only intermediate headers when loading descendant paths,
without adding unwitnessed blocks to the accepted parent or child-witness tables.

Refresh the pinned upstream snapshots and regenerate the complete publication,
ancestry, strict/weak views and contribution sidecars from matching inputs.
Add three authenticated Namecoin descendants and withdraw the unsupported
234,108 acceptance while retaining its raw observation as unresolved.
Correct current accounting and preserve dated recovery receipts. Treat bulky
private exports and unchanged historical coverage reports as on-demand outputs
rather than prerequisites for each publication refresh.

Retain exact schema and manifest-inventory checks, and document archive-root
priority for selecting matching source inventories.

Keep ancestry source coordinates stable when inputs move between staged data
trees, preserving selected aliases and redacting external archive paths.

Leave paths without a serialized root header unresolved during normal ancestry
reconciliation. Reject contradictory supplied headers and preserve the committed
coverage gate; hash-only upstream membership cannot establish a stale root.

Authenticate encountered stale roots against their active-chain predecessors
and retain full ancestry when upstream adds stale-fork continuations.

Allow complete ancestry publication from a selected data tree, validating and
installing its matching error, epoch and ancestry inputs together. Keep retained
classifier dependency bytes separate from refreshed publication inputs.

Refresh upstream default-branch metadata on every pin check or update so a
retired cached branch cannot hide new stale-block or invalid-block evidence.

Select Huntercoin and Xaya classifier inventories and companions as one complete
family in publication, relevance classification and ancestry reconciliation.
Reject missing or ambiguous
members before using a fallback source.

Authenticate Xaya child heights against the complete child transaction body,
including Merkle and witness commitments and the canonical BIP34 prefix.
Reuse the existing body authenticator at the Xaya transaction offset.

Use the Kraft native dumps as the foundation inputs for Huntercoin and Xaya.
Remove Huntercoin's superseded Arweave fetcher, binary/index/failure workflow
and native overlap option, with their retired tests. Use normal shared height
resolution for the current Xaya canonical family without legacy scan-position
handling or a separate canonical source label. Use the ordinary archive layout
for both current classifier families, with historical source acquisitions
retained as dated private provenance only. Consolidate duplicated catalogue
counts and mocked failure tests while retaining exact-key and real-input checks.
Preserve the acquisition CSV columns and non-coinbase evidence
dispositions. Replace remaining copied catalogue totals with exact relationships.
Remove the retired mixed-chain classifier filter; the native producer selects the Bitcoin
branch before its raw output reaches classification. Route invalid-block
diagnostic sweeps through the current Kraft families and raise their completeness
floors while preserving authenticated height semantics. Align current validity,
contribution and node-source guidance with the replacement data and retained
ancestry evidence.

Add foundational native Huntercoin block-file acquisition. Authenticate genesis-linked heights, SHA-256d child targets
and the child-to-parent AuxPoW commitment, retain complete parent coinbase
and proof bytes privately, and refuse incomplete or contradictory inputs.
Enforce the same commitment and effective child-target profile in Xaya.
Share exact native framing with Xaya, accepting zero-filled reserve gaps
while rejecting unexplained nonzero bytes and truncated records. Add explicit
offline extraction recipes for both chains.

Publish the Kraft native-dump recovery with 78 accepted Huntercoin and 42
accepted Xaya direct-stale observations, preserving every previously accepted
event. Authenticate the two Huntercoin-witnessed continuations of the
BIP66-invalid fork through complete header paths and a reviewed canonical-root
placement receipt. Preserve the additional sibling-chain witnesses of four
invalid parents, including eight previously strict observations and the
upstream-listed 363,736 parent. Add the narrow ancestry-evidence sidecar and
fail-closed validator, bringing the error catalogue to 53 parents and 121 child witnesses.
Retain the additional Huntercoin witness of the known BIP34-invalid 331,674
parent. Keep original source buckets and private proof bytes for reproducibility.

Add a private live Terracoin node profile for verified retained state, with
bounded resources, no bootstrap import, and restart disabled by default until
the node is accepted.

Add maintained render-only Compose policy tests, run by `just test-node-infra`
and the default pytest suite, for the Terracoin offline and live profiles and
the Fractal base and offline profiles. They check noncreating retained binds,
the disabled default restart, offline port resets and isolation flags, the
omitted bootstrap import, live RPC scoping and resource limits,
required-variable failures, and rejection of mutated profiles. The Docker
Compose CLI becomes a test prerequisite, verified explicitly in CI.

Centralise novelty accounting in `results/novelty.md`, generated with
`just novelty` and verified with `just novelty-check`. Replace per-chain CSVs
and repeated current novelty claims with report links. Require complete compact
inputs and a verified upstream pin, preserve the report on failure, and share
Git provenance helpers with attribution so failed inspection stays unknown.

Keep this repository as a read-only source of published Research evidence for
the Monitor importer.

Complete the body-invalid catalogue with four P2SH failures and the Eligius
197,438 and AntPool 584,802 coinbase overpayments. Preserve all seven child
witnesses, bringing the catalogue to 49 parents and 107 observations, and
remove those witnesses from accepted-stale outputs. Fetch authenticated bodies
from a pinned invalid-blocks dependency and normalise 380,992 to
`time_below_mtp`. Require that canonical token throughout validation and retain
strict rejection-reason equality when comparing publications. Regenerate the
affected publication and novelty outputs.

Move four externally verified body-invalid parents (474,294, 477,115, 783,426
and 784,121) into the error catalogue, increasing it to 43 entries and 100
child observations. Pin merged invalid-blocks evidence and authenticate the
matching bodies locally, including their catalogue coinbase scriptSig. Remove their 12 accepted-stale observations and retire
the annotation-only F2Pool overlay. Preserve child-identity records and raw
source verdicts. Apply catalogue exclusion in validated-output writers so a
fresh classification cannot restore these parents. Height 584,802 is admitted by the subsequent correction above.

Align the Qbit node workspace with the profile model the other node workspaces
use, so the retained node can serve the Monitor's live capture. The base
Compose file now publishes RPC on one selected host address (loopback by
default), takes its restart policy from the environment with `no` as the
default, and carries a CLI health check; a new offline overlay serves
networkless reads of the retained datadir. The start recipes never build or
pull the retained image, and the README documents the private config lines a
remote poller needs (container-interface RPC binding, a client allowlist by
role, one `rpcauth` line), the restart-policy flip after acceptance, and the
rollback to the loopback bind.

Add a pinned Qbit archival node workspace and explicit complete-chain
acquisition adapter. Validate Qbit's distinct proof layout, version rules and
display-order commitments, preserve lower-work controls, and seal only scans
with every active-chain height and predecessor edge accounted for. Replay sealed
RPC captures through the normal producer, reject oversized commitment pushes
as height evidence, and integrate Qbit publication with 2,536 canonical and
four accepted stale observations. Retain all 24 excluded synthetic parents
privately and preserve the complete existing Monitor evidence baseline.

Document immutable archive inputs and path-preserving consolidation of exact
duplicates. Keep original metadata receipts and replace disposable binary
build inputs instead of modifying shared archived files in place.

Support Fractal disk adoption with explicit retained-image selection,
noncreating binds, the original configuration filename, networkless reads
and graceful lifecycle commands. Enable live restart only after acceptance.

Add Elastos and RSK container workspaces around their preserved native runtime
inputs. Keep node logs under data binds, preserve Elastos's complete node root
and RSK's complete datadir including active unitrie, and provide networkless
read profiles with explicit graceful lifecycle commands.
Preserve one JSON value per RSK RPC argument and reject malformed or multiple
values before sending a request.

Consolidate RSK's container storage into one noncreating data bind so all live
state can reside on the research VM's main disk without a separate SSD volume.

Add Namecoin and Syscoin container workspaces using their preserved native
Linux binaries, with exact build-time hash checks, separate private config
binds and offline read profiles. Preserve the existing node versions and
index state; enable automatic restart only after live-cutover acceptance.

Add offline archival overlays and configurable retained image/datadir
selections for Argentum, Bitmark, Crown, Doichain, Elcash, Emercoin, IXCoin,
Myriadcoin, Terracoin and Unobtanium. Disable automatic restart, reject missing bind
sources, and keep historical start/stop commands explicit. Align Elcash's
configured RPC port across the daemon, health check and CLI.
Keep Bitmark's legacy RPC on its default loopback sockets by omitting
`rpcallowip`, which triggers wildcard binding, and the unsupported `rpcbind`.
Allow five minutes for ordinary historical container shutdown, and make
explicit stop/down recipes wait for database flushing without a forced timeout.

Add isolated archival overlays for CoiledCoin and SixEleven, with RPC queried
through their existing container CLI recipes. Preserve configured datadir
selection, reject missing bind sources and retain stopped containers. Keep
SixEleven's credential-suppressing wrapper and direct missing-config errors
towards restoring the original configuration when adopting preserved data.

Keep the remaining historical and surveyed Blast, Jincoin, Lyncoin
and Xaya workspaces stopped between sessions, with automatic restart disabled
and explicit retained-container start/stop commands.

Make the Devcoin Docker workspace support on-demand archival operation with
retained-container start/stop commands, automatic restart disabled and an
explicit foreground daemon. Keep its local-source bundle build and offline
Linux runtime overlay in the repo so archival deployments use the canonical
recipes unchanged. Exclude datadirs and RPC credentials from its build
context, and document verification when adopting a native node. Correct the
`getblockhex` recipe's shell-variable expansion and stop if its height lookup
fails.

Process the complete March 2026 I0coin snapshot through extraction, Bitcoin
classification and independent AuxPoW verification. Retain all 189,652
self-target-valid observations, accept 191 direct stales (25 additional
I0coin witnesses), and preserve complete coinbases and genesis-linked child
heights in all 191 accepted direct-stale rows. Add two witnesses for existing
invalid parents and correct one
child height by independently traversing its ancestry. Accept explicit
authenticated-ancestry placement provenance for error witnesses whose source
does not supply a Bitcoin height. Regenerate full evidence, relevance and
Monitor from the complete source selection, retaining 189,649 I0coin
full-evidence observations and two strict unknown observations. Refresh
cross-chain chronological novelty; the 25 additional witnesses do not
introduce a new Bitcoin header.

Regenerate the complete publication with the expanded I0coin evidence while
retaining the merged RSK recovery. Increase direct observations from 3,784 to
3,809 without changing the 2,161 unique Bitcoin headers. Independently compare
all 26 novelty CSVs against the pinned upstream bytes and chronological chain
order, retaining the 331-row contribution sidecar and 264 header fills.
Preserve 21 accepted descendant parents and 33 authenticated child witnesses,
and publish the 39-parent error catalogue with 88 observations. Keep the full
source population, final Monitor rows and deduplicated header totals distinct.

Provide a pinned SpaceXpanse ROD archival-node workspace for a complete,
unpruned historical sync with transaction indexing and assume-valid disabled. Add
the checked archival throughput variant that raises only ROD's per-peer
in-flight block cap from 16 to 128 after source verification, retaining the
global window and native validation while using a distinct rollback-selectable
image tag.
Build from a checksummed local source archive, keep RPC inside the container,
and separate comprehensive parent-evidence extraction from publication gates.

Register ROD's external-target PowData evidence and complete historical child
header coverage. Add a fail-closed canonical companion producer that binds the
complete audited extraction and independently reviewed full child and Bitcoin
bodies, then emits the single authenticated canonical observation without
fabricating an empty direct-stale dataset.
Require the reviewed Bitcoin body artifact and its receipt-bound digest, and
reject reparsed ROD bodies unless their Merkle and pinned-height checks pass.
Bind the selected chunk and complete classification inventory through the
audit-pinned summary, recompute the envelope digest, and execute frozen parser
source directly without adjacent bytecode caches. Keep canonical companions
visible without hiding missing primary inventories on other chains.

Publish the complete combined I0coin/RSK/ROD generation with 1,283,972 Monitor
observations, including 1,279,987 canonical rows. Preserve all 1,283,971 prior
observations and add exactly one ROD canonical witness. Authenticate all
3,019,417 historical child-header observations across 18 source rows, with
zero unrecoverable rows.

Derive every monitor publication artifact path from one sanitized logical
output root, and let externally staged builds name their final destination
explicitly without leaking or misreporting the physical build directory.

Recover RSK canonical blocks and every advertised uncle across the sealed
height-zero range `[0, 9220905)`. Preserve 18,609,230 full parent headers and
166,082 intentional skips in the private archive, and retain the verified
236,073-row canonical companion. Extend the accepted direct-stale dataset
from 337 to 353 without changing prior rows, adding six chronological
upstream-new claims. Record that no parent observation below RSK 139,999 passes
its own proof-of-work target, including the height-112,829 canary.

Treat a canonical companion as the effective primary source when a registry
chain has no stale or full inventory, so canonical-only ROD counts and
manifests retain the source metadata of the evidence actually consumed.

Restore complete Namecoin coinbase output vectors from the private classified
inventory (#52), adding 784 scripts across 455 accepted rows. Require complete
coverage, matching parent evidence and exact ordered address-subset agreement
before replacing the loader. Make the normal blkdat classifier emit complete
output vectors in the final rendering and reject partial claims before
RPC or writes, without a follow-up repair command. Refine filtered and
recipient-only claims to exact scripts, document the unchanged pool labels and
stronger tag matches, and carry the restored accepted-row vectors through a
complete Monitor rebuild. Preserve source-level claims in full evidence.
Replace the completed rendering migration with
a read-only output validator. Read retained publication output cells with their
acquisition semantics so old Namecoin projections accept restored exact vectors.

Recognize RSK fallback proofs by their variable-width RLP signature structure,
including the 68-byte mainnet proof at height 653. Reject malformed encodings,
invalid scalar values and short proofs with Bitcoin coinbase or merkle material.
Keep the existing checkpoint and skip-ledger schema so interrupted acquisitions
can resume their pinned range. Signer and chain-rule validation remain with the
trusted RSKj source.

Provide the research worker container with read-only checkout and archive
mounts, a separate writable work directory, and Git/LFS tooling for verified
RSK classification provenance. Keep jobs explicit and output private.

Make RSK archive extraction retry-safe and resumable over an explicit pinned
range. Separate RPC batching from durable checkpoint intervals, validate
canonical continuity and advertised uncle identities, and record only the
recognized RLP fallbacks plus the height-zero genesis sentinel in a coupled
private skip ledger. Content-bind every committed byte segment, recheck the
end identity before sealing final content digests, and require that completed
checkpoint before classification. Stage the classifier output family, publish
its hash manifest last, require a clean classifier worktree, preserve and
recheck the original code and data fingerprints immediately before promotion,
verify the manifest during fresh RSK publication, and retain Bitcoin
Core-confirmed canonical observations with the complete source RSK sidecar
bundle.

Resolve classifier dependencies inside the research checkout by repository-relative
path so moving a sealed run between archive hosts does not change its provenance.
Keep custom external dependencies relative to the manifest, and retain digest
verification in both cases. Retry transient RPC failures per batch while keeping
each durable interval atomic. Preserve the compact validated-stale schema and
its separate child-identity hydration requirement for historical inputs. Join
authoritative compact stale verdicts onto every matching fresh RSK observation
without collapsing distinct child witnesses. Resolve raw and skip-ledger paths
relative to their checkpoint so sealed bundles remain verifiable after relocation.
Deduplicate compact RSK parent verdicts by Bitcoin height and hash, selecting the
earliest child witness deterministically while retaining all full observations.
Recheck raw extraction and skip-ledger bytes when consuming classifier manifests.
Bind the Bitcoin epoch-reference table used by rejection routing, require
canonical companions beside their manifest, and allow distinct RSK witnesses in
the publication dataset invariant while preserving compact parent uniqueness.
Recheck non-canonical headers and placements above the starting Bitcoin tip
before sealing classification. Require unchanged decisions and a stable final
tip so concurrent chain growth cannot silently turn a canonical row into a stale.

Allow `RSK_RPC_URL` to select the archive endpoint from a research worker.
Document a settled extraction endpoint and distinguish retried RPC failures
from integrity failures that require diagnosis before resume.

Bump the pinned `bitcoin-data/stale-blocks` baseline to upstream `d15c8e9` and
rebuild every surface that reads it. Upstream added two stale blocks on top of
`102ba00`. The first, height 589,477, is a stale this project recovered from
Emercoin and RSK, and upstream recorded it with a byte-identical header, so the
contribution sidecar drops to 325 rows (308 first-claimed direct stales plus 17
stale descendants). The second, height 544,959, is witnessed by no integrated
merge-mined chain and only grows the effective baseline to 3,116 rows. The
header-fill sidecar is unaffected at 264 rows, since upstream recorded both new
rows with headers and neither is a hash-only row this project could fill.

Regenerate the Emercoin and RSK novelty CSVs, the only two that carry 589,477,
and recompute the baseline-dependent counts in `docs/process-data-outcomes.md`,
`docs/auxpow-recovery.md`, and the two chain docs. Emercoin moves to 57
also-in-upstream and 39 novel, which drops its chronological novelty from 29 to
28. RSK moves to 208 also-in-upstream and 129 novel, computed against the
337-row set the side-chain reclassification below produced rather than the 298
rows that preceded it; its chronological novelty stays at 115 because Emercoin
already first-claims 589,477.

Reclassify RSK's archived raw extraction with the side-chain-aware
active-chain test. The original bespoke classifier treated any
`getblockheader` hit as canonical, silently filing 39 side-chain parent
headers (real recovered stales, all already in the upstream census) as
canonical; RSK was missed by the fleet-wide June 2026 remediation because its
classifier does not use the shared driver. The committed loader input grows
from 298 to 337 accepted direct stales with zero regressions, the
stale-descendant witness ledger gains RSK's observation of the BTC 941,882
descendant (32 to 33 witnesses, that parent's fifth chain), and the rebuilt
monitor publication carries 343 RSK rows (was 303). Along the way, fix the
classifier to emit the four child-identity contract columns and explicit LF
terminators, fix RSK child-identity recovery after a reclassification (uncle
metadata for error-observation parents now resolves through the
`rsk_error_blocks.csv` sibling, and freshly surfaced descendant witnesses can
be nominated as identity targets), and enrich the i0coin error-observation row
with its recovered coinbase outputs in the rebuilt error-observation export.

Normalize `coinbase_outputs` onto one rendering contract across every
committed dataset. The column records Bitcoin parent-coinbase payouts, but each
acquisition path rendered it differently: raw scriptPubKey hex for most chains,
Bitcoin addresses with BTC amounts for Terracoin (satoshi integers for Bitcoin
Vault, whose binary parse reads the uint64 directly), hex with
satoshi amounts for Hathor and the stale-descendant module, and the *child*
chain's base58/bech32 for Namecoin and Syscoin, which showed Bitcoin payouts as
`N...`, `M...`, `6...`, `S...`, and `nc1...` addresses. Entries are now
semicolon-joined `<payout>` or `<payout>:<value_sats>`, with the Bitcoin
mainnet address for address-bearing standard templates and raw scriptPubKey hex
for P2PK, nulldata, and nonstandard scripts. A payout known only from a child
node's decode renders as `pkh(<hash160>)`, since that node derives the same
address from a P2PKH and a P2PK output. The transformation is
rendering-only: all 34,270 entries across 3,303 rows keep their exact payout
identity, order, and amount.

`just validate-coinbase-outputs` verifies the contract without rewriting data,
a committed-data test pins it, and every extractor now
emits it through `format_outputs_canonical`, replacing the two divergent
`format_outputs_pkhex` / `format_outputs_addr` conventions. JSON-RPC extraction
now reads `scriptPubKey.hex` rather than the node's decoded `address` field,
which is what rendered Bitcoin payouts as child-chain addresses at the source.
Completeness is now stated rather than inferred: `coinbase_output_claims` no
longer reads a bare address list as a filtered projection, since under one
contract that rendering no longer implies an address-filtered source, and
Namecoin's entries carry the `~` marker its acquisition warrants, decided per
row: 1,476 rows came through the address-filtered path, while 24 arrived as
complete raw-script vectors and stay position-exact. Without this the
normalization would have relabelled 1,058 position-exact rows across ten
chains as filtered.

Regenerate Monitor evidence and strict/weak payloads with the current output
rendering contract during the complete September publication. Closes #50.

Provenance corrections after review: legacy-cell normalization at the archive
and ancestry read boundaries is now keyed on acquisition provenance, owned by
`coinbase_output_claims`. Only Namecoin's acquisition dropped outputs its
node could not name, so only its legacy address-only cells gain the `~`
marker (`FILTERED_ACQUISITION_CHAINS`); and a legacy cell from an
address-decode acquisition (`CHILD_DECODED_ACQUISITION_CHAINS`: Namecoin,
Syscoin, Terracoin) parses its addresses as recipient-only claims even in
Bitcoin's version-0 form, because such a decode collapses P2PK to the same
address. That collapse is proven in the data: for one shared parent block,
Devcoin and Unobtanium hold output 1's raw P2PK script while the Terracoin
decode rendered the P2PKH-form address of the same hash160, so promoting
those addresses to exact scripts would make cross-chain evidence merges abort
on conflicting scripts. `reconcile-stale-ancestry` now normalizes legacy
inventory cells with the same provenance rather than reading filtered
ordinals as absolute transaction positions, and the column renderer's
amount-less script-prefix form (`6a*`) now round-trips through the parser.
The RSK extractor's private-tier tail evidence now uses the same rendering
(it previously wrote pipe-joined `value:script_hex`, reversed against the
contract; already-archived raw files keep that historical form and are not
read by the pipeline), as do the Lyncoin candidate-inventory and Vcash
canonical-companion producers, which previously wrote raw semicolon-joined
scripts without amounts. `format_outputs_canonical` also stops dropping an
output whose script bytes are unavailable: the slot renders amount-only (or
as an empty gap) so later outputs keep their transaction positions, the
normalizer preserves a leading gap instead of renumbering past it, and the
claims parser accepts the legacy RPC `type:value` placeholders (template
types become script-prefix claims, `76a914*` for `pubkeyhash` and so on;
`multisig` and `witness_unknown` establish only the amount) so archive rows
carrying them normalize instead of aborting publication. The JSON-RPC amount
path fails closed on a value that is not a whole number of satoshis instead
of rounding it, matching the parse side. Earlier committed loader rows from
raw-script acquisitions retained payouts without amounts. Adding amounts
preserved by a selected source is a pure refinement the publication floor
accepts (documented in data-reference.md).

Hydrate `btc_header_hex` for the 228 accepted Namecoin rows whose loader
input carried no header (their keys were already upstream, so the original
compact input deferred to the upstream record). The bytes come from the
committed monitor evidence and each recovered header is byte-verified against
the row's committed hash, `btc_prev_hash`, `btc_time`, and `btc_bits`. The
header-fill sidecar grows from 91 to 264 rows and the
missing-header-for-upstream-fill warning drops to zero. The complete September
Monitor rebuild uses those loader headers directly and no longer records the
old `namecoin_header_hydration` note in its manifest. Closes #48.

Publish the header-fill contribution sidecar
(`data/upstream_header_fills.csv`): the publication-gate-accepted candidates
whose `(height, hash)` already exists upstream but is recorded without a
header, 91 rows when introduced (grown to 264 by the Namecoin loader-header
hydration above). The sidecar
builder emits it alongside `data/new_stale_blocks_for_upstream.csv` from the
same committed inputs, so fills disappear on regeneration once upstream
records the header.

Bump the pinned `bitcoin-data/stale-blocks` baseline to upstream `102ba00`
(September 2026) and regenerate the contribution sidecar ahead of the next
upstream PR. The sidecar drops to 326 rows (309 first-claimed direct stales
plus 17 stale descendants): upstream's fork.observer automation independently
added the RSK-recovered rows at heights 903,259 and 927,647 with byte-identical
headers. Upstream also removed six catalogued error-block rows plus the
height-74,638 row and filled 13 previously header-less historical rows, so the
affected per-chain novelty CSVs (RSK, Fractal) and the baseline-dependent
counts in `docs/process-data-outcomes.md` are refreshed to match. The
monitor-evidence and stale-ancestry surfaces are untouched: rerunning
unknown-stale ancestry against the new known-stale set needs the private
classifier inventories and remains the documented post-merge step.

Add the body-invalid stales overlay
(`data/error-blocks/body_invalid_stales.csv`): annotations for accepted VALID
direct stales whose complete block body is known consensus-invalid from an
externally observed full block, starting with the two F2Pool `bad-blk-sigops`
blocks at heights 783,426 and 784,121. The overlay is not part of the
error-block catalogue or its exclusion gate — the sigop excess is provably not
derivable from the committed bytes (the embedded legacy sigops scale to below
the 80,000 limit; the remainder needs spent-prevout context), so the rows keep
their accepted statuses and the catalogue keeps its offline re-derivation
standard. A fail-closed validator (`just validate-body-invalid-stales`,
`stale_blocks_analysis.body_invalid_overlay`) enforces validated-stales
membership, catalogue disjointness, the rule-vocabulary boundary, and — when
the pinned stale-blocks clone is fetched — the archived block files' SHA-256,
header hashes, and legacy sigop counts.

Publish the error-block and stale-descendant observation inventories by chain
directly in the monitor manifest so downstream consumers can validate the
canonical ledgers without reconstructing their metadata.

Require the exact stale-descendant parent-verdict, stale-descendant witness-ledger,
and error-observation witness-ledger schemas, including complete CSV row widths,
and require every persisted parent gate cell to carry its accepting verdict. Make
monitor publication authenticate every error-observation row against ordinary
evidence rules and the canonical ledger, and reject duplicate `(height, hash)`
keys in the MTP context sidecar.

Remove every ancestry recovery copy after a fully successful in-process
rollback, preserve all copies when rollback is incomplete, and block a new
publication when any adjacent recovery file from any process remains.

Preserve multiple distinct authenticated child events from one chain when they
witness the same accepted stale-descendant parent. Resolve hydration, recovery,
ancestry, and error-observation joins by exact child event, reject ambiguous or
cross-parent reuse, authenticate headerless descendant witnesses through the
selected child-identity index, require canonical POSIX source paths, and validate
Xaya identities with its external `PowData` `nBits` contract.

Require the canonical stale-descendant witness ledger before attribution can
admit any parent verdict, and fail provenance fingerprinting if an expected
publication input disappears.

Require every stored ancestry terminal to exist in the selected data tree's
accepted per-chain or pinned upstream direct-stale inputs, excluding that
tree's canonical error blocks. Reject an authenticated child event that is
assigned to more than one Bitcoin parent.

Preserve address-derived payout recipients through canonical coinbase-output
reconciliation so legacy bare-address and `address:value` evidence still
supports pool attribution. Match refined P2PK outputs by their recipient
HASH160 without treating P2SH or witness programs as the same target.

Fail closed when stale-ancestry reconciliation lacks Bitcoin's canonical
`nBits` for an inferred height. Treat catalogue error blocks as explicit
invalid ancestry terminals so every child and deeper descendant is emitted
only as an uncatalogued-error diagnostic. Collapse compatible physical archive
copies only after they resolve to the same authenticated child event, reject
conflicting copies, and normalize Bitcoin-family display-order child hashes
before storing their logical witness identity while keeping RSK hashes forward.
Keep RPC credentials out of the `just` launcher output when operators supply
them explicitly.

Treat split unknown inventories as the same source family as their complete
classifier inventories so scan-order child heights cannot become authenticated
publication facts. Reject every low-level ancestry output that resolves under a
canonical data or results publication surface. Authenticate each committed
parent's stale-root height, fork depth, path endpoints, and every serialized
predecessor link before accepting its ancestry verdict.

Keep the authored future-limit follow-up in `docs/error-blocks.md` and make the
time-rule sweep report fully regenerable without copying prose from the report
it replaces.

Route every stale-descendant consumer through the canonical parent loader,
cross-check parent chain/count summaries against the witness ledger, and emit
reconciliation notes only from the current run. Require each reconciled parent
header to come from the selected authenticated observations, and keep
unjudgeable candidates in diagnostics instead of the canonical parent table.
Rebuild the pending-upstream sidecar solely from current validated inputs,
without using its prior output as a header cache.

Publish the complete stale-ancestry result as two committed tables: 21 accepted
parent verdicts in `data/stale_descendants.csv` and 32 authenticated
child-chain witnesses in `data/stale_descendant_observations.csv`. Reconciliation
evaluates the full candidate population from declared trusted roots, requires
active-mainchain placement for direct roots, gives consensus-invalid candidates
error-block precedence, and treats source bucket labels as audit evidence only.
Require publication to name the Bitcoin Core verification source explicitly and
persist that non-secret label with each exact active-hash-at-height verdict.

Publish 39 consensus-invalid full-proof-of-work Bitcoin parents and 86 recovered
child observations. Four ancestry-derived parents re-derive
`bip34_coinbase_height_mismatch`; their eight Namecoin, Devcoin, and Ixcoin
witnesses are authenticated by source coordinate, archive SHA-256, source
coinbase and available Bitcoin header evidence, and node-verified 80-byte child
headers.

Refresh Namecoin and Fractal Bitcoin against the same Bitcoin Core generation.
Publish 1,649 accepted Namecoin direct-stale observations and 40 Fractal
observations, retain 456,660 and 58,970 canonical rows respectively, and project
the recovered Namecoin witness at Bitcoin height 941,882 as a stale descendant.

Publish monitor evidence as one coherent transaction. Regenerate every ordinary
artifact, the error-observation aggregate, counts, and manifest from the same
authenticated source population. Project a strict orphan's Bitcoin height only
from the relevance classifier's authenticated BIP34 verdict, rejecting missing
or conflicting strict heights while leaving weak verdicts timestamp-only.

Publish error-block observations on the 34-column monitor union schema,
hydrate RSK sidecar cells from committed child-identity, and keep RSK keccak
child hashes in forward node order. Ordinary publication excludes those
five RSK error parents; identity recovery includes them in the RSK work list
and tries canonical `eth_getBlockByNumber` when classified uncle metadata is
absent.

Collapse the duplicated per-chain and per-sweep scaffolding onto shared entry
points. Thin AuxPoW classification is now
`scripts/classify/classify_stales.py --chain <key>` over a `CHAIN_SPECS` row,
and the thirteen per-chain classify scripts retain only a delegation to that
shared `classifier_cli` command. The six standard raw-hex AuxPoW extractors move
their argument parsing, resume handling, and row building into the shared
`extract_driver` lifecycle and keep only child-RPC construction and the version
gate; importing `config.py` no longer creates output directories, so `--help`
can read `CHAIN_SPECS` on a read-only host. The unknown-ancestry recovery
pipeline splits out of `scripts/analysis/reconcile_unknown_stale_ancestry.py`
into `reconcile_observations.py` for observation loading, `ancestry_walk.py` for
ancestry traversal, and `reconcile_publication.py` for report publication,
leaving the script as the coordinating entry point and emitting its run summary
once. The four error-block sweeps take their repeated flags, reader choice,
coverage preflight, and report writing from `scripts/analysis/_sweep_common.py`
and their inventory fixtures from the shared test helper, with the four rule
implementations and the fail-closed time-rule order unchanged.

Catalogue Bitcoin height 957780 (`time_below_mtp`) from merge-mining-monitor
live capture, with recovered Namecoin, Syscoin, Fractal, and Elastos witnesses.

Split monitor-facing evidence projection from full-evidence source
normalization without changing schemas, publication contracts, or output data.

Unify Hathor acquisition and classification around one range-neutral dataset.
Record terminal metadata for the caller-declared height range, retain every
version-3 proof and its funds-and-graph bytes in one sealed acquisition row,
and classify that dataset directly into the standard terminal categories in a
single atomic run. Remove the separate raw/supplement acquisition path and the
persisted classifier phases. Historical private artifacts require a disposable
operator transform outside the publication path.

Publish the authenticated Hathor result from height 0 through 6,593,796 as one
corpus:
3,658 canonical observations, 6 accepted direct stales, 248,760 unknowns,
6,279,947 near rows, and 1 classifier-emitted error block. Record the zero
strict/weak result and retain source-authenticated child identity on the six
compact stale rows.

Keep Hathor in the active-child publication identity gate while leaving it out
of the separate sidecar-hydration set, and include its reconstructed Bitcoin
coinbase scriptSig in strict-height relevance classification. The complete
rerun assessed all 248,760 unknown rows and retained the zero strict/weak
result.

Require relevance inventories to account for every non-excluded unknown row in
a private full-inventory source before publishing monitor evidence, normalizing
blank classifications and matching source identities while authenticating
Hathor child hashes against reconstructed headers.

Validate every monitor publication against one manifest root and one complete
set of ordinary artifacts. Require exact schemas, classifications, hashes,
heights, serialized parent and child headers, source provenance, stable row
ordering, numeric counts, and matching artifact paths across the counts CSV and
manifest. Preserve accepted identities and reject duplicates, undeclared
chains, category overlap, malformed encodings, and incomplete publication sets.

Treat physical rows that share one authenticated
`(chain, btc_header_hash, child_block_hash)` event as a single semantic-floor
claim only when the retained row refines every committed category and evidence
field. Preserve injective multiplicity for distinct child hashes and for sparse
rows without authenticated child identity.

Authenticate stale-descendant witnesses against the committed observation
ledger and validate strict and weak orphan verdicts against the committed
Bitcoin epoch references. Preserve direct-stale verdicts, expected `nBits`, RSK
sidecar fields, coinbase evidence, relevance metadata, and child-observation
multiplicity across the transaction.

Require every error witness to carry an authenticated child identity and keep
ordinary and consensus-invalid validation contracts separate within the same
complete publication transaction.

Add the pool-attribution layer. The repo has always retained coinbase
evidence for a later attribution phase; this lands that phase. A pinned
clone of bitcoin-data/mining-pools joins the fetched datasets, and
`just attribute` turns the retained evidence into an export of pool labels
for the merge-mining-recovered stales.

Identification matches each coinbase against the registry: scriptSig tags
longest-first, then coinbase OP_RETURN outputs, then payout addresses.

The record set is this repo's own recovered evidence: every merge-mining
recovery loader plus the stale descendants. The upstream census is not labelled
here; the
combined census-plus-recovered set belongs to the stale-rate analysis,
which the companion repo assembles from the same functions.

Every row carries three attribution fields: the tag-owner `pool`, a
`template_producer` that folds modern proxy-pooled tags into the entity that
actually built the template, and an `attribution_basis` naming the kind of
evidence (`coinbase`, `rsk_historical`, or `unattributed`). RSK's labels
come from a historical miner registry and only ever appear under their own
basis, never as current attribution.

The export is a gitignored run product, not a committed dataset. The
observed-vs-expected analysis and the propagation-era scheme live in a
companion analysis repo, so this repo carries no era constants;
`docs/pool-attribution.md` states the boundary and the export contract.

Label error blocks during classification. A shared routing step sorts every gate-rejected stale
candidate by what the rejection means, re-deriving the broken consensus rules
from the row's own bytes. The three meanings are ranked rather than tested in
any convenient order, because one row can satisfy several of them: a placement
rejection makes the row `unknown` first (with no active-chain parent its height
was never established, so no height-dependent rule is trustworthy); a
difficulty that is not Bitcoin's at that height also makes it `unknown` and
outranks a broken rule, since a foreign SHA-256 chain's header is not an
invalid Bitcoin block, the sole exception being
`nbits_retarget_not_applied`, whose bits are the previous epoch's by
definition; only then does a proven violation become
`classification=error_block` in its own bucket file; and a rejection whose
evidence proves nothing stays a rejected stale, as does one whose canonical
`nBits` was never recorded. Contamination is decided from the persisted
`expected_nbits` rather than the verdict string, which the later header-context
gate can overwrite.

The routing runs uniformly across the shared driver, the four direct-gate
classifiers, the namecoin/i0coin classifier, RSK (version, median-time-past,
and retarget rules only, as its proof exposes no coinbase), the unified Hathor
classifier, and the stale-descendant reconciliation. Hathor loads the committed
retarget-epoch table, so an epoch-start candidate carrying the previous epoch's
bits becomes an error block rather than being dropped, and its re-routed
unknowns remain in the unknown inventory. The ancestry
reconciliation derives rules only from header bytes that authenticate against
the claimed hash, routes consensus-invalid candidates before writing the
accepted parent and witness tables, and uses internal error-row staging only as
build mechanics. The classifier output
writer fails loudly on an unrecognised classification instead of silently
dropping the row, and its `rejected` count spans every bucket the routing
produced (with a `rejected_stale`/`rejected_error_block`/`rejected_unknown`
breakdown) so a fully re-routed run cannot report zero rejections.
`nbits_retarget_not_applied` and the two `bip34_*_coinbase_height_missing`
rules join the shared derivation, the rejected-rows sweep gains namecoin
coverage, and the RSK classifier refuses aliased output paths before it opens
any of them. Every committed error block re-derives under the shared decision.

Preserve LF line endings in both error-block CSV writers and make the offline
error-block validator reject every row whose `classification` is not exactly
`error_block`. Publish stale-descendant parent verdicts only when the accepted
parent row and an exact authenticated witness agree on chain, Bitcoin identity,
and source coordinates. Preserve source classification as audit provenance
without using it to decide the parent verdict.

Project each accepted parent verdict onto the exact witnesses in
`data/stale_descendant_observations.csv`, retaining the source bucket only as
audit provenance. Regenerate the complete
monitor-evidence publication from the authenticated source estate so every
committed payload follows the same current publication contract, including an
empty stale-gate axis for canonical and unresolved-unknown rows, plus blank
child heights where the offline source cannot authenticate consensus height.
Publish the exact BIP34 child height for 19,610 Xaya canonical observations
whose source artifacts record block-file positions rather than authenticated
consensus heights.

Require a stale-descendant projection to match the source chain, Bitcoin
height, and header hash, so a mistyped source height cannot enter monitor
evidence or satisfy its publication preflight. Make the error-block module
validator reject duplicate canonical keys and duplicate child observations,
and require aggregate chain declarations to match the exact witness ledger.
Require every committed error-block sweep inventory to meet its recorded
minimum row baseline before replacing a publication report. Add Elastos to the
rejected-row sweep coverage map.

Classify the preserved Elastos and Syscoin raw extracts against Bitcoin Core
and publish 44 additional valid direct stales. Include the shared
Elastos/Syscoin stale descendant, recover child identity for all retained
monitor rows, and rebuild the monitor evidence,
novelty outputs, and stale-ancestry module. Make normalized evidence inputs
idempotent, remove Elastos-only classifier columns and status semantics, and
exclude the mixed upstream-contribution sidecar from the direct-stale root set
so descendant publication cannot rewrite its own ancestry on a later run.

Stop persisting block-file scan order as child-chain data. Generic `blk*.dat`
extracts now omit scan sequence and leave unresolved height blank; the RPC
normalizer fills only an authenticated consensus height resolved by child hash.
Remove the old synthetic i0coin `child_height`, CoiledCoin `clc_height`, and
archived Doichain height values while retaining uniform blank height columns
and their other evidence. Normalize every committed validated CSV to the same
16-column core schema, with source-specific research columns trailing. Exports
with one or more rows lacking an exact child height disclose
`child_height=unavailable`.

Derive Xaya's exact consensus child height from its BIP34 child coinbase after
the `PowData`/`CAuxPow` wrapper and fail the output transaction if any
merge-mined record lacks that enforced height. Validate every populated field
in incomplete coverage bundles, require the stale-descendant coverage input,
and align canonical-companion `source_rows` accounting with the deduplicated
publication projection.

Require Huntercoin classification to start from its refreshed raw extraction,
refuse empty live child-identity recovery work lists, and accept a recovered
identity only when both source and sidecar heights are nonnegative integers.

Integrate VCash's partial canonical recovery through the standard discovered
`vcash_canonical_blocks.csv` source and normal evidence validation path. Remove
the generic pre-normalized supplemental-evidence escape hatch and its separate
publication guard, preserving the actual child timestamps already carried by
the VCash recovery source.

Define the standard Bitcoin-family AuxPoW extraction column order once and use
it across all 12 ordinary RPC extractors. Reject pre-hydration schemas across
every custom appender, require live identity sidecars to agree with complete
source-authenticated bundles, reject Git LFS pointers and malformed evidence
schemas in child-header coverage, and document the shared 16-column validated
stale layout.

Publish all 32 authenticated stale-descendant witnesses through their exact
per-chain monitor rows with `classification=stale_descendant`,
`validation_status=VALID_STALE_DESCENDANT`, and
`relevance_reason=valid_stale_descendant`. Retain each witness's source bucket
only in the audit ledger. Publication fails closed if
any accepted `(chain, btc_header_hash)` observation is absent, and provenance
redaction resolves relative paths before deciding whether they are
repository-local.

Consolidate complete and partial child-header authentication in the shared
parser, separate Huntercoin source-index and acquisition-coverage validation
from its scan driver, remove redundant contract tests, and enforce unused-name
checks. CI now runs lint, formatting, and leak checks once; exercises the unit
suite across supported Python versions without downloading LFS payloads; and
runs the `dataset`-marked publication invariants once with Git LFS. Child
identity recovery now skips optional canonical rows, keeping uniform canonical
publication from expanding a bounded non-canonical recovery into a full-chain
scan.

Store every per-chain monitor-evidence publication payload in Git LFS while
keeping its counts CSV and JSON manifest in ordinary Git, and emit generated
evidence and child-identity CSV line endings as LF directly so regenerated
artifacts remain byte-reproducible.

Teach every historical Namecoin-family extraction path to emit authenticated
child-chain evidence directly from its original block source. Raw RPC blocks,
decoded JSON dumps, offline `blk*.dat` scans, Huntercoin block binaries,
Blockbook responses, and Xaya's `PowData` wrapper now produce
`child_block_hash`, `child_header_hex`, `child_block_time`, and `child_nbits`;
the classifier and evidence exporters preserve and validate the same bundle.
`just child-header-coverage` reports per-chain hydration coverage and fails on
header/hash, header/time, or header/`nBits` contradictions. The completed
source-authenticated regeneration covers 2,933,154 of 2,933,154 historical
rows with zero unrecoverable rows, plus all 6 accepted stale-descendant source
observations. The generic classifier's primary accepted and rejected
publication outputs now use the established normalized `btc_height` /
`btc_header_hash` / `btc_bits` schema. Its full `--classified-output` inventory
retains the source-specific `btc_stale_height` / `btc_hash` / `btc_bits_hex`
fields and validation annotations. The normalized rejected rows no longer carry
standalone `nbits_match` or `post_bch_fork` columns; those diagnostics remain
represented by `validation_status` and `expected_nbits` and are preserved as
standalone fields in the full classifier inventory.

Publish consensus-invalid full-proof-of-work Bitcoin blocks ("error blocks")
as a first-class, re-derivable dataset and add `error_block` as a primary
classification value.

- New `data/error-blocks/error_blocks.csv` is simultaneously the rich evidence
  dataset and the exact-key exclusion gate. Its 39 rows each carry
  `classification=error_block` and a named,
  mechanically re-checkable `rejection_reason`; the gate keys off that value
  directly via `src/stale_blocks_analysis/error_blocks.py`. A committed
  `data/error-blocks/mtp_context.csv` sidecar carries the canonical parents'
  median-time-past for all three MTP-rule rows.
- `error_block` is added to the primary `classification` vocabulary alongside
  `canonical`/`stale`/`unknown`/`stale_descendant`/`near`: a consensus-invalid
  full-PoW block witnessed via merge mining that was never a stale/orphan
  contender. This is a **breaking vocabulary change for the
  merge-mining-monitor importer** and its ported relevance classifier; renames
  and additions must land in lockstep with the monitor (documented in
  `docs/data-reference.md` and `docs/upstreaming.md`). Blocks that merely fail
  the PoW target are not error blocks; they remain `near`.
- The canonical error-block catalogue, MTP context, and child-observation
  ledger are reviewed together. The offline validator
  `scripts/analysis/validate_error_blocks.py` re-derives every row's full PoW
  and named violation from committed bytes and checks exact witness coverage
  in CI.
- Four sweeps under `scripts/analysis/` sharing `scripts/analysis/_sweep_common.py`
  hunted for new members, each with a dated report under
  `results/analysis/error-blocks/`. The rejected-row sweep found and promoted
  height 717,696 (`nbits_retarget_not_applied`, witnessed by emercoin and
  syscoin); height 946,213 (`time_below_mtp`) was added from merge-mining-monitor
  live evidence. The time-rule sweep found 0 `time_below_mtp` violations and
  resolved all 15 `time_beyond_future_limit` flags as late-mined (0 violations),
  establishing that the future-limit rule is not mechanically re-checkable
  offline. The version/BIP and coinbase-form sweeps found 0 new error blocks
  (no accepted VALID stale is an error block; the single
  `coinbase_scriptsig_length_above_100` member is real).
- Represent height 656,478 only as a valid `stale_descendant`. Its predecessor
  is a trusted stale root, so the candidate is not a direct stale or an error
  block. No validated-stales baseline changes.
- New `scripts/reports/report_error_blocks_by_chain.py` generates per-chain
  observation views under `results/analysis/error-blocks/by-chain/` as
  diagnostics (not committed loader inputs), via `just error-blocks-report`.

Recover node-verified child block identity for the five active hydration chains
(Namecoin, RSK, Syscoin, Elastos, and Fractal) and publish it through the
monitor-evidence exports, so merge-mining-monitor's dataset importer can key
imported rows exactly like live capture and deduplicate against it. Hathor's API
acquisition retains source-authenticated child identity directly, so it does
not need a separate hydration ledger.

- New `scripts/extract/recover_child_identity.py` recovers each row's child
  block hash and timestamp by height -> hash -> block RPC against the live
  child nodes, verifying the Bitcoin parent linkage re-derives from every
  fetched child block. The five active hydration ledgers
  contain 2,325 chain/header observations (1,932 distinct Bitcoin parent
  headers; 239 parents observed by more than one chain). Small historical
  Devcoin and Ixcoin ledgers add ten source-row-authenticated observations;
  across all seven generic ledgers the directory contains 2,335 observations
  for 1,933 distinct parents, 245 of them observed by more than one chain.
  Results are committed under `data/child-identity/`.
- The evidence schema gains `child_block_time` (after `child_block_hash`),
  and both the monitor and full-evidence exports hydrate the child identity
  columns from `data/child-identity/` at build time, refusing identities
  recorded at a different child height. A publication monitor build
  (without `--allow-partial`) now fails closed when a live-chain row lacks a
  verified identity, because the monitor importer deliberately skips such
  rows; `recover_child_identity.py --limit` requires a disposable
  `--output-dir` so a smoke run can never truncate the committed identity
  files.
  Hydrated child hashes use the pipeline's internal (wire) byte order
  (forward for RSK), matching monitor storage. Coverage lands in the counts
  `notes` as `child_identity_hydration=hydrated:N`, and the five active
  hydration chains are targeted unconditionally: a missing, empty, or
  verification-less identity file surfaces as `missing_identity` (fatal to a
  publication build) instead of silently narrowing the target set.
- The RSK monitor export appends the seven columns the monitor's
  `rsk_merge_mining_evidence` sidecar requires (`rsk_miner`,
  `merge_mining_hash`, `is_uncle`, `uncle_index`, `uncle_parent_height`,
  `rsk_merkle_proof`, `rsk_coinbase_tail`), sourced from the live RSK node
  and cross-checked against the classified recovery metadata.
- The stale-descendants parent-summary export is deliberately outside the exact
  child-identity contract: its rows represent parent verdicts rather than
  individual chain witnesses, so its child identity columns stay empty. The
  counts row records `child_height=unavailable` and
  `parent_verdicts_only_witnesses_in_observation_ledger`;
  all 32 authenticated source-chain witnesses are published through their
  exact per-chain rows with source-authenticated child evidence. Six of those
  observations have complete historical child headers and belong to the 17
  refresh chains reported by `results/child-header-coverage.csv`; the live-chain
  observations use the independently node-verified child identities under
  `data/child-identity/`.
- Because the strict/weak orphan projections mirror the monitor export's
  schema, the regenerated RSK projection also carries the seven sidecar
  columns; the other chains' projections gain only `child_block_time`.
- Regenerate all 28 ordinary monitor artifacts, the error-observation
  aggregate, counts, and manifest from the same complete inputs. Normal
  publication includes every available canonical row for every chain, with no
  per-chain allowlist, together with accepted direct stales, accepted
  descendants, and strict/weak unknown-row observations.
  `--skip-canonical` remains available only for explicit disposable
  diagnostics. The strict/weak projection contains 24 strict and 10 weak
  observations across 7 chains.
- Retain complete dated external refreshes for all 17 canonical classifier
  inventories and the 30-artifact normalized full-evidence set. Regenerate
  all 17 historical committed validated inputs and
  `results/child-header-coverage.csv` from the normal source paths. The
  Electric Cash rerun now carries parent output scripts; Terracoin carries
  source-native parent output addresses; Bitcoin Vault classifies 2,566
  canonical and 9 accepted stale rows from 169,939 ordered acquisitions.
- Make publication preflight source-aware without weakening coverage floors:
  accept canonical rows already present in an authoritative full inventory,
  merge split unknown companions for relevance coverage, and avoid inspecting
  unrelated sources when a chain has no strict/weak baseline rows. Resolve
  repository-relative CLI paths before provenance redaction so regenerated
  rows keep reproducible in-repo source paths. Doichain's authoritative
  50,621-row inventory remains an explicit archive-layout declaration rather
  than a smaller substitute.
- Harden the final provenance and validation contract: redact private archive
  staging roots, union disjoint canonical companions by exact header identity,
  preserve original input row numbers in evidence diagnostics, and fail closed
  on malformed Terracoin RPC child-header fields.

The scheduled Bitcoin epoch-reference refresh now merges its own pull request
once CI passes, instead of leaving it for a manual merge. Opening the pull
request with an `AUTOMATION_PAT` repository secret is what makes this possible:
a pull request opened with the default `GITHUB_TOKEN` never triggers a workflow
run, so there was no CI result to gate on. Without the secret the refresh
degrades to the previous open-and-wait behaviour.

## 0.1.0 - 2026-07-22

Initial public release of the merge-mining research pipeline, documentation,
reproducible node infrastructure, and compact datasets.
