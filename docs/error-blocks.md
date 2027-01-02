# Error blocks: consensus-invalid full-PoW Bitcoin blocks witnessed via merge mining

An **error block** is a full-proof-of-work Bitcoin block, witnessed via
merge-mining evidence, that *would have been* a stale/orphan contender except
that the block itself violates a consensus rule. It lost no race; it was never
eligible to race. The proof of work is real (the header hash meets the Bitcoin
target in force at the claimed position), the merge-mining commitments are
authentic, but the block is consensus-invalid for a specific rule, verified locally or
by independently reviewed external evidence.

The category is defined by three necessary conditions:

1. **Full proof of work.** The 80-byte header's sha256d digest meets the
   Bitcoin target in force at the claimed position. A header that merely fails
   the PoW *target* is not an error block; it is a share / `near` row, a
   different category that is permanently out of scope. This distinction is
   re-verified per row via `hash_meets_btc_difficulty`, never inherited from
   a source rejection label.
2. **Merge-mining-witnessed.** The header is recovered from merge-mining
   evidence embedded in a sibling chain's block, including two blocks recovered
   from merge-mining-monitor live captures of the same commitments.
3. **At least one verified consensus violation.** Header/coinbase and context
   rules are re-derived locally. Body rules may use a reviewed, commit-pinned
   invalid-blocks verdict, with matching body identity authenticated locally.
   A source classification alone never establishes invalidity.

Error blocks are catalogued in `data/error-blocks/error_blocks.csv` and carry
the primary `classification` value `error_block` (see
[`data-reference.md`](data-reference.md) "Value vocabularies"). The dataset is
simultaneously the rich evidence record and the exact-key exclusion gate. Public
loaders, upstream novelty calculations, the upstream sidecar builder,
full-evidence and relevance exports, and unknown-ancestry reconciliation all
derive the exclusion key set from its `classification == "error_block"` rows
via `src/stale_blocks_analysis/error_blocks.py`.

The Fractal witness at child height 1,936,022 for error parent 957,780 uses
internal hash `ce9ba3d1f11ccfb630656b5f6b3f997dbc548deb8b4c3ab010bd22fbefafba35`.
This is the byte reversal of the native `getblockhash` result
`35baafeffb22bd10b03a4c8beb8d54bc7d993f6b5f6b6530b6cf1cf1d1a39bce`,
and matches the original Monitor live observation. Correcting byte order must
preserve every byte, including when transcribing a reviewed repair plan.

## The rule set

Every rule below is a necessary Bitcoin consensus condition, so a single
failure is conclusive evidence that the block is invalid. Enforcement heights
are the constants in `stale_blocks_analysis.config`; header and coinbase gates
are reused from `stale_blocks_analysis.btc_stale_validation`. Inherited invalidity
requires the complete reviewed header-path contract in `error_ancestry.py`.

| Rule token | Rule | Enforcement |
|---|---|---|
| `bip34_v2_coinbase_height_mismatch` | BIP34 coinbase-height prefix, first stage: version 2 or newer blocks must begin the coinbase scriptSig with the exact serialized height | from height 224,413 |
| `bip34_coinbase_height_mismatch` | BIP34 coinbase-height prefix, second stage: the prefix is mandatory for every valid block and version 1 is rejected | from height 227,931 |
| `bip34_coinbase_height_missing` | Mandatory BIP34 coinbase-height prefix is absent | from height 227,931 |
| `bip34_block_version_below_2` | BIP34 minimum block version 2 (vocabulary-only; no committed row uses it yet) | from height 227,931 |
| `bip66_block_version_below_3` | BIP66 minimum block version 3 | from height 363,725 |
| `bip65_block_version_below_4` | BIP65 minimum block version 4 | from height 388,381 |
| `coinbase_scriptsig_length_above_100` | Coinbase scriptSig serialized length must be 2 to 100 bytes (the historical token name; the gate enforces the full 2–100 bound) | height-independent |
| `coinbase_scriptsig_length_below_2` | Coinbase scriptSig serialized length below the 2-byte minimum (the same 2–100 gate; vocabulary-only, no committed row uses it yet) | height-independent |
| `time_below_mtp` | Block `nTime` at or below the canonical parent's median-time-past (including 380,992, 946,213 and 957,780) | height-independent |
| `nbits_retarget_not_applied` | At a retarget-boundary height (`height % 2016 == 0`) the block carries the previous epoch's `nBits` instead of the newly retargeted value, while still meeting full proof of work | epoch boundaries |
| `consensus_invalid_parent` | Complete full-work predecessor path reaches a reviewed minimum-version-invalid root | root rule at its declared height |
| `time_beyond_future_limit` | Block `nTime` more than 2 hours beyond network-adjusted time | **not mechanically re-checkable offline** |

BIP34's two-stage rule is applied explicitly because modern Bitcoin Core buries
the deployment at 227,931 and does not replay the earlier rolling-threshold
transition for alternative historical branches.

The minimum-version gates (`bip34_block_version_below_2`,
`bip66_block_version_below_3`, `bip65_block_version_below_4`) use a hard height
cutover at the observed canonical activation heights (227,931 / 363,725 /
388,381). This is an approximation of Bitcoin Core's actual IsSuperMajority
enforcement, which required a rolling threshold of 750-of-1000 blocks to
*lock in* and then 950-of-1000 to *enforce* the new minimum version. The
approximation is exact for a direct stale, which covers every committed
minimum-version row, and exactly at the boundary as much as far past it. Core counts
the vote over the block's OWN ancestors, and a direct stale's parent is
canonical, so its 1000-block window is the same window the canonical block at
that height has and the two verdicts cannot differ. Distance from activation is
not what decides it. What decides it is whether the block's ancestry within
that window IS the canonical chain, and for a direct stale it is, by the same
node lookup that made it a direct stale in the first place.

The cutover can therefore diverge from Core in one case: a stale-fork
block whose branch left the canonical chain *before* activation. Core judges it
against the rolling threshold state on its own fork, where a different version
mix can give a different verdict. That is the descendant path, and it is why
`descendant_consensus_rules` refuses to promote a descendant on a version rule
alone. By contrast, high-bit headers (`0x80000000..0xFFFFFFFF`) produced by
broken version-rolling masks (such as BTC.com's October 2018 cluster at heights
543,804, 544,024, and 544,600) are genuinely consensus-invalid (`bad-version`):
Bitcoin Core stores `CBlockHeader::nVersion` as signed `int32_t` and checks
`block.nVersion < 4` in `ContextualCheckBlockHeader`, which is why BIP320
restricts version-rolling to `0x1fffe000`. A future exact `IsSuperMajority`
fork-ancestry replay is tracked as GitHub issue #21; until it lands, treat the
minimum-version tokens as canonical-context verdicts, not universal descendant
ones.

The `time_beyond_future_limit` row is deliberately empty. Bitcoin's real
future bound is network-adjusted time (or local node clock in modern Core) plus
two hours, which is not reconstructable from committed offline evidence, and
Bitcoin Core rejects a future-dated header with `BlockValidationResult::BLOCK_TIME_FUTURE`
(`time-too-new`) without marking it permanently failed (`BLOCK_INVALID_HEADER`).
Once the validating node's clock passes `nTime - 7200s`, the exact same 80-byte
header becomes consensus-valid, unlike `time_below_mtp`, which is a permanent,
state-independent `BLOCK_INVALID_HEADER` violation re-checkable offline from the
canonical parent's median-time-past. Aligning with `bitcoin-data/invalid-blocks`,
transient `BLOCK_TIME_FUTURE` rejections are not admitted as permanent
`error_block` entries. The July 2026 19-inventory time-rule sweep omitted
Namecoin (whose child timestamps live in `data/child-identity/namecoin_child_identity.csv`)
and found zero future-dated blocks in the other 19 inventories; a subsequent
Namecoin-hydrated audit verified 19 Braiins Pool (Slush Pool) direct stales
(`388,747` to `395,096`) whose `nTime` exceeded Namecoin's commit timestamp by
2.19 to 123.13 hours, explaining why contemporary nodes rejected them at race
time while keeping them classified as `stale` rather than `error_block`. The
detailed child-chain evidence for both populations is recorded below.

### Future-limit follow-up investigation

The time-rule sweep flagged 15 observations representing eight distinct
blocks. The Devcoin/Ixcoin blocks each appear in both chains' inventories. The
2026-07-30 follow-up resolved them by comparing each candidate's Bitcoin
`nTime` with the committing child block's time.

An AuxPoW commitment in a child block is an existence proof: the Bitcoin
header must have existed by the time the child block that commits to it was
created. The child block time is therefore an independent upper bound on the
header's real creation time. A candidate whose `nTime` sits within minutes of
that commit time cannot be meaningfully future-dated under the real rule,
whose network-adjusted-time bound tracks the wall clock that the commit time
approximates.

For each candidate, the investigation computed `btc nTime - child block time`.
A delta within five minutes is two orders of magnitude below the 7,200-second
future-limit threshold and is consistent with ordinary timestamp jitter, not a
future-limit violation.

| height | hash (prefix) | seen on | `btc nTime - child block time` |
|---|---|---|---|
| 256558 | `05dcc986` | Devcoin / Ixcoin | +252s / +123s |
| 256558 | `97dc0e4c` | Devcoin / Ixcoin | +99s / +131s |
| 256558 | `2dfbdd2e` | Devcoin / Ixcoin | +4s / -30s |
| 261419 | `15a6ab8f` | Devcoin / Ixcoin | +41s / +42s |
| 297835 | `07b28cb1` | Devcoin / Ixcoin | -290s / -129s |
| 297835 | `53b3fce4` | Devcoin / Ixcoin | +290s / +90s |
| 297835 | `64cb2f55` | Devcoin / Ixcoin | +149s / +270s |
| 379924 | `011bf0d4` | Unobtanium | +152s |

All deltas are within five minutes, with a maximum absolute delta of 290
seconds. None of the eight distinct blocks is a provable
`time_beyond_future_limit` violation. All eight are consistent with late
mining: the header was genuinely created after the canonical winner for its
height, which is exactly why it is stale. None was admitted to the error-block
catalogue. Even the extreme Unobtanium case at height 379,924 (`011bf0d4`),
whose `nTime` is 125.22 hours beyond the canonical parent time, was committed
152 seconds before its own `nTime`. It is a very late block, not a future-dated
one.

When Namecoin's authenticated child timestamps (`data/child-identity/namecoin_child_identity.csv`,
re-verified directly against live Namecoin Core `getblock` and the six following
Namecoin blocks `child_height + 1..6`) are joined, 19 Braiins Pool (Slush Pool)
direct stales between heights `388,747` and `395,096` (December 16, 2015 to
January 30, 2016; Namecoin heights `262,936` to `269,208`) have `btc_time`
exceeding `child_block_time` by `+7,897s` (`+2.19h`) up to `+443,254s`
(`+123.13h`, at height `395,020`, hash `00000000000000000450bb3843bd6200d4d6324410292733b6987aa06b3ad669`,
committed in Namecoin `269,137`). For 17 of the 19 headers, `btc_time` also
exceeds the maximum timestamp of the next six Namecoin blocks by `+16,444s` to
`+440,889s` (the two borderline cases, `393,398` and `394,552`, sit at `+4,853s`
and `+3,427s` above `max(next 6 Namecoin blocks)`). Namecoin's `CAuxPow::check`
verifies parent proof of work and Merkle inclusion without enforcing Bitcoin's
two-hour future-timestamp acceptance check on the parent header, so unbounded
miner `nTime`-rolling shares won Namecoin blocks while contemporary Bitcoin
nodes rejected the headers as `time-too-new` (`BLOCK_TIME_FUTURE`). Because
`BLOCK_TIME_FUTURE` is transient rather than a permanent `BLOCK_INVALID_HEADER`
consensus failure, all 19 remain accepted `stale` rows here and in
`bitcoin-data/stale-blocks`.

`nbits_retarget_not_applied` is distinct from a plain `nBits mismatch`
rejection at a non-boundary height. The latter is the contamination gate's
target class (a share/`near` row whose difficulty context is not Bitcoin's),
not an error block. The error-block case is specifically the
retarget-not-applied at an epoch boundary where the header still meets full
proof of work at the real Bitcoin difficulty with a wrong `nBits` field.

## The dataset

`data/error-blocks/error_blocks.csv` is the single source of truth: one
committed consolidated file, because error blocks are chain-independent (one
invalid Bitcoin block is witnessed by many sibling chains, and the exclusion
gate is global). Columns, ordered for the loader:

```
height, hash, btc_prev_hash, btc_header_version, btc_time, btc_bits,
expected_nbits, btc_header_hex, coinbase_height, coinbase_scriptsig_hex,
source_chains, source_child_observations, classification, rejection_reason,
rules_violated, first_observed_child_time, provenance
```

`hash` is in display order; byte order is handled via
`stale_blocks_analysis.auxpow_chainid` helpers. `classification` is
`error_block` for every data row, so membership in the dataset means
consensus-invalid. `rejection_reason` is the primary (first) failure in
the ordered gate composition; `rules_violated` is the pipe-joined full set.
The `btc_header_version`, `btc_time`, `btc_bits`, and `coinbase_height`
columns are convenience/audit values derived from `btc_header_hex` and
`coinbase_scriptsig_hex`. They are kept so the CSV is human-auditable without
re-parsing. `just validate-error-blocks` re-derives them from the committed
bytes and rejects any disagreement.
`provenance` records the artifact each row's facts came from.

A committed sidecar, `data/error-blocks/mtp_context.csv`, carries the
canonical parent's median-time-past for the `time_below_mtp` rows, keyed by
`(height, hash)`, so the rule re-derives offline. Each key is unique; duplicate context rows fail validation
instead of overwriting one another.

### Composition and per-rule counts

The dataset holds **55 rows** (55 distinct `(height, hash)` blocks), spanning
Bitcoin heights 173,928 through 957,780. They include heights 946,213 and
957,780 (`time_below_mtp`), height 717,696
(`nbits_retarget_not_applied`), height 649,674
(`bip34_coinbase_height_missing`), and the stale-ancestry candidates at
331,673, 331,674, 402,610, and 422,059 whose committed bytes re-derive
`bip34_coinbase_height_mismatch`. Per-rule counts by primary
`rejection_reason`:

| Rule | Rows |
|---|---:|
| `bip34_v2_coinbase_height_mismatch` | 12 |
| `bip34_coinbase_height_mismatch` | 13 |
| `bip34_coinbase_height_missing` | 1 |
| `bip65_block_version_below_4` | 5 |
| `bip66_block_version_below_3` | 3 |
| `coinbase_scriptsig_length_above_100` | 1 |
| `time_below_mtp` | 3 |
| `nbits_retarget_not_applied` | 1 |
| `bad-txns-inputs-missingorspent` | 2 |
| `bad-blk-sigops` | 2 |
| `block-script-verify-flag-failed` | 4 |
| `bad-cb-amount` | 4 |
| `consensus_invalid_parent` | 4 |
| **Total** | **55** |

Because one invalid block is witnessed by several sibling chains, the 55
blocks produce 123 per-chain observations: namecoin 51, devcoin 19, ixcoin 20,
rsk 7, syscoin 5, elastos 5, xaya 2, emercoin 1, fractal 1, groupcoin 1, hathor 1,
i0coin 6, huntercoin 3, and unobtanium 1.
Per-chain observation views are generated as diagnostics (see "Per-chain
views" below).

The complete March 2026 I0coin snapshot adds two detailed witnesses to
already-catalogued Bitcoin errors and corrects the child height of an existing
witness. It adds no new error parent:

| Bitcoin height | I0coin child height | Recovered evidence |
|---|---:|---|
| 331,673 | 1,315,879 | New witness; the parent coinbase incorrectly encodes Bitcoin height 331,674. |
| 331,674 | 1,315,884 | New witness; the parent coinbase incorrectly encodes Bitcoin height 331,675. |
| 367,047 | 1,546,541 | Existing BIP66 version-2 error witness; corrected from child height 1,546,542. |

All three witnesses have verified full child-block and AuxPoW bytes in the
retained snapshot. Their child heights come from complete header-hash ancestry
to the I0coin genesis. A separate traversal of the raw block files confirmed
1,546,541 parent edges for the last witness; its old height equals the number
of linked headers including genesis. Its child coinbase begins with difficulty bits,
not a usable height prefix. The ledger retains the exact child headers,
source coordinates, source hashes and verification provenance.

Height 656,478 is not an error block. Its predecessor is a trusted stale root,
so it is represented as a valid `stale_descendant` in
`data/stale_descendants.csv`.

## Externally verified body-invalid blocks

Four parents passed the available header/coinbase profile but are invalid on
body rules: heights 474,294 (`missing_unconfirmed_parent`), 477,115
(`bad-txns-inputs-missingorspent`), and the F2Pool pair 783,426 and 784,121
(`bad-blk-sigops`). Their independent verdicts are pinned to merged
[invalid-blocks PR #5](https://github.com/bitcoin-data/invalid-blocks/pull/5),
commit `4d7063b3c8ddf7ab0dcc7deaa18f61d35952ba25`. The sidecar names the exact
JSONL row for each verdict. invalid-blocks establishes invalidity without using
Research's classification; references back here support merge-mining witnesses.

These four parents are catalogue members and no longer accepted stale inputs.
Their 12 observations remain in `error_block_observations.csv`: four Namecoin
witnesses and two each from Syscoin, Elastos, Xaya and RSK. Child-identity files
are unchanged. Source paths beginning `git/<commit>/` preserve the exact prior
validated-input row and its file digest, so removal from the current loader
input does not erase provenance. Raw archive classifications remain unchanged.
The former two-row F2Pool overlay and its validator are retired.

For the F2Pool pair, independent evidence establishes a sigop cost of 80,003
against the 80,000 limit. The embedded legacy counts, 18,630 and 18,051, scale
to only 74,520 and 72,204; Research does not repeat the prevout-dependent
P2SH/witness calculation. It authenticates the complete bodies instead.

A subsequent admission adds six parents from invalid-blocks commit
`aadce82e948f63bde0befd14f21a84aa45f45cde`: the four P2SH redeem-script failures
at 173,928, 173,957, 173,998 and 174,605, plus the coinbase overpayments at
197,438 and 584,802. The P2SH rule maps to Core's
`block-script-verify-flag-failed` reject family; `bad-cb-amount` retains its
own name. Independent upstream checks establish the named failures using
complete bodies and authenticated previous outputs. Research authenticates
those bodies without repeating the rule verification.

All seven retained child observations survive: four Namecoin events, the
Ixcoin and Devcoin witnesses of 197,438, and Elastos's witness of 584,802.
The upstream record for 197,438 lists Ixcoin; Research additionally preserves
its independently retained Devcoin event. Together these admissions bring
the catalogue to 49 parents and 107 observations. The catalogue parent set at that admission
matched the merge-mining-witnessed subset of the 143-entry upstream pin.
The committed catalogue and publication use `time_below_mtp` at 380,992.
Validation accepts only that canonical token, and publication preservation
requires exact rejection-reason equality. The completed data correction does
not leave a runtime alias or rename exception.

Two further AntPool empty-block coinbase overpayments at heights 494,933
(`namecoin:370986`) and 544,568 (`namecoin:420298`) carry zero-step
`coinbase_merkle_branch` proofs (`btc_merkle_root == coinbase_txid`) that claim
2,500,000,000 satoshis (`25 BTC`) during the 12.5-BTC subsidy era
(`bad-cb-amount`, pinned to [invalid-blocks PR #34](https://github.com/bitcoin-data/invalid-blocks/pull/34)
merge commit `dddba8ea744ceb155a486acead04e330d25740a4`), bringing the catalogue to
55 parents and 123 observations. Upstream's `verify_blocks.py` establishes the
`bad-cb-amount` subsidy failure on the 1-transaction bodies in PR #34 without
relying on Research's classification, while Research authenticates the body
digests, header identities, coinbase scriptSigs, merkle roots, and witness
commitments via `validate_body_evidence`.

## Huntercoin witnesses of the BIP66-invalid fork

The Kraft dump supplies genuine Huntercoin witnesses of Bitcoin headers
363,732 (`0000000000000000155f2519d35cd5d2869900bcc5093594b27763a0315390b4`)
and 363,733 (`00000000000000000cb7a20ee4e199e347ad7369936abae53a1518efa531ec61`),
at child heights 772,341 and 772,368. Both headers use version 3, but their
predecessor path reaches the version-2 invalid root at 363,731. The reviewed
root record is pinned to [invalid-blocks JSONL line 115](https://github.com/bitcoin-data/invalid-blocks/blob/aadce82e948f63bde0befd14f21a84aa45f45cde/data/invalid-blocks.jsonl#L115).
Bitcoin Core confirmed its predecessor at canonical height 363,730; that
serialized parent and the stable source label are retained in the sidecar.

`ancestry_evidence.csv` binds each new catalogue key to its complete path.
The normal validator authenticates every predecessor edge, required target
and full proof of work, then re-derives the root's BIP66 minimum-version
violation. The complete source screen also authenticates the later parents at 363,735
and 363,736 through the frozen six-header BTC Relay fixture at commit
`1cf676d387c4514770b91e4ca15094194f446677`. The intermediate 363,734 header
is an ancestry anchor without a recovered child witness. Four sidecar rows
admit 13 genuine child events: two Huntercoin, three I0coin, four IXCoin and
four Namecoin witnesses. Native Namecoin header/AuxPoW reads authenticate the
previously unpublished 363,736 witness at child height 237,737.

All four descendants carry `consensus_invalid_parent`. Eight previously
published strict observations move to the error aggregate, and three
previously private 363,736 witnesses enter it. That last parent occurs in the
pinned stale-blocks CSV and is now excluded by the exact catalogue key.
Original unknown source buckets remain unchanged. None of these parents is an
accepted stale descendant.
The root itself has no recovered child witness and is only an ancestry anchor.
All 49 preceding parent identities, header evidence and rules, and all 107
preceding witness identities and evidence are preserved. Catalogue source
summaries gain genuine new witnesses; ledger catalogue-row coordinates shift
after sorting.
This check does not replay block bodies or the native active chain. See
[`historical-events.md`](historical-events.md) for the historical fork comparison
and the retained I0coin empty-block coinbases.

The same dump adds a Huntercoin witness of the already catalogued BIP34-invalid
parent at 331,674, at child height 460,428. Its complete native AuxPoW authenticates
the parent header, coinbase Merkle inclusion and child commitment. This adds
one genuine observation without changing the parent verdict or exclusion key.

## Evidence standard

Catalogue membership derives from evidence, not a source bucket label. The
original 39 entries use local header/coinbase or context-rule verification.
Those violations are re-derived from committed bytes by the offline validator,
`scripts/analysis/validate_error_blocks.py`,
which is wired into `tests/` so it runs in CI. For every row it re-checks,
with no live RPC:

1. full proof of work via `hash_meets_btc_difficulty` (separating error
   blocks from shares);
2. each rule token in `rules_violated`, by re-running the matching gate in
   `btc_stale_validation` against the committed header/coinbase bytes;
3. `expected_nbits` against the committed `data/bitcoin-epoch-reference/`
   retarget table; and
4. `time_below_mtp` against the committed
   `mtp_context.csv` sidecar.

A row that fails re-derivation fails the test suite. The catalogue, context and evidence
sidecars, and exact observation ledger form one reviewed canonical data module.
Run `just validate-error-blocks` to validate the complete module using the
pinned public body dependency, without private archive inputs or live RPC. Population sweeps remain diagnostic research tools and fail
closed when their required private inputs are absent.

The validator also supports externally verified body-rule verdicts through
`body_evidence.csv`, beside the catalogue. Its columns are `height`, `hash`,
`rule`, `block_file`, `block_sha256` and `evidence_url`. The reference must name
an exact row of `bitcoin-data/invalid-blocks` at a full commit hash. Admission
requires checking that the referenced invalidity evidence is independent of
Research's classification; links back to Research may establish witnesses only.
The validator checks the reference's form, not its remote content or CI result.

For these entries, Research checks the body digest, header identity, catalogue coinbase scriptSig, transaction
merkle root and applicable witness commitment. Before SegWit activation at
481,824, a commitment-looking output alone does not require witness data.
Required bodies resolve under the pinned invalid-blocks `blocks/` directory
(`INVALID_BLOCKS_DIR` selects the clone). `scripts/fetch-data.sh` fetches this
public dependency from `data-sources.tsv`; missing bodies fail validation.
No prevouts are fetched and no body-rule verdict is re-derived here.
The closed body-rule set is `p2sh_redeem_script_failure`,
`missing_unconfirmed_parent`, `bad-txns-inputs-missingorspent`,
`bad-cb-amount` and `bad-blk-sigops`. P2SH maps to
`block-script-verify-flag-failed`; `missing_unconfirmed_parent` maps to
`bad-txns-inputs-missingorspent`. The other reject families match their rule
tokens. Unknown rules still fail.

The twelve body-rule catalogue entries and their sidecar are installed. Complete
validation requires their bodies in the pinned invalid-blocks clone; missing
bodies fail, rather than silently skipping authentication.

The four ancestry-derived errors and their ten authenticated child
observations are reviewed members of that canonical module. Their observation
rows retain exact source coordinates, source-file SHA-256 values, and verified
80-byte child headers. The catalogue retains the parent header and coinbase
scriptSig that prove the named violation. `just reconcile-stale-ancestry`
validates the canonical error module before scanning, excludes those parent
hashes from stale-descendant publication, and aborts without installing output
if it discovers any uncatalogued consensus-invalid candidate. It does not
rewrite the error module.

The offline validator deliberately does NOT require every error block to extend
an active-chain parent. Direct-stale candidates receive that active-parent
placement check from the online classification pipeline. The four reconciled
descendant errors instead extend a stale or invalid parent, and their Bitcoin
height is derived from the authenticated ancestry path as `prev + 1`. The
offline validator's job is to prove the named consensus violation from the
committed bytes; it does not replace either classification-time active-parent
checks or reconciliation-time ancestry validation.

The two new I0coin witnesses retain `source_classification=unknown` and a
blank `source_btc_height`, matching the classifier inventory. Their
`btc_height_provenance=catalogue-authenticated-ancestry-placement` records that
the Bitcoin height comes from the catalogue's verified ancestry placement.
The ledger validator allows a blank source height for that token or
`catalogue-active-parent-placement`; other provenance values still require a
valid source height. This distinction records how the height was established.
It does not bypass catalogue membership, exact witness and source-coordinate
checks, child-header authentication, or re-derivation of the named Bitcoin
consensus failure.

## Classification-time labelling

Error blocks are an outcome of the normal classification pass.
`route_rejected_stale_rows`
(`src/stale_blocks_analysis/btc_classify.py`) sorts every gate-rejected stale
candidate by what the rejection actually means, re-deriving the broken rules
from the row's own bytes via `consensus_violations` rather than parsing the
verdict string:

The three meanings are ranked, not tested in whatever order is convenient,
because one row can satisfy several of them and the weakest claim has to win
(`rejection_route` owns the order):

1. a placement rejection (the predecessor is not on the active chain) makes the
   row `unknown` first. Without an active-chain parent the row's height was
   never established, so every height-dependent rule re-derived from its bytes
   is unreliable;
2. a contamination rejection (the difficulty is not Bitcoin's at that height)
   also makes the row `unknown`, and it outranks a broken rule: a foreign
   SHA-256 chain's header is not an invalid Bitcoin block, even when its bytes
   would break a Bitcoin rule. Contamination is read off the persisted
   `expected_nbits` rather than the verdict string, because the later
   header-context gate can overwrite an `nBits` REJECTED and erase the only
   trace of it. The one exception is `nbits_retarget_not_applied`, whose bits
   are the previous epoch's by definition, the sanctioned `nBits` mismatch that
   really is a Bitcoin consensus violation;
3. only then does a proven consensus violation make the row
   `classification=error_block`. Private classifier staging carries the full
   pipe-joined `rules_violated` set into transactional reconciliation. The
   rules are the evidence for the claim, while `validation_status` names only
   the gate that fired first, which for `nbits_retarget_not_applied` is a
   generic `nBits` mismatch. The committed catalogue and observation ledger,
   not the staging rows, are the public classification surface;
4. a rejection whose evidence proves nothing stays a rejected stale, as does
   one where the canonical `nBits` was never recorded, since nothing then shows
   the header is Bitcoin's at that height.

The same routing runs in the shared driver (16 chains), the four classifiers
that call the gate directly (elastos, coiledcoin, geistgeld, groupcoin), the
namecoin/i0coin classifier, the RSK classifier (which can only ever produce
the version, median-time-past, and retarget rules, since its proof exposes no
parent coinbase), and the unified Hathor classifier. The stale-descendant
reconciliation applies the identical derivation to its rejected candidates
(`descendant_consensus_rules` in
`src/stale_blocks_analysis/reconcile_publication.py`), judging only rows
whose supplied header authenticates against the claimed hash and whose path,
proof of work, and canonical bits all verified. Consensus-invalid candidates
leave the accepted descendant population before publication, so
`data/stale_descendants.csv` only ever carries `stale_descendant` rows. Internal
error-candidate diagnostics are disposable reconciliation output rather than a
publication input or another classification surface. Hathor uses
the same shared verdict and rejection-routing vocabulary directly, without
persisted intermediate phases.

Every gate rejection is still counted, whichever bucket the routing moved the
row into: `write_classifier_outputs` returns the total as `rejected` plus the
`rejected_stale` / `rejected_error_block` / `rejected_unknown` breakdown.

The committed dataset is the publication surface and exclusion gate. Adding a
parent is an explicit reviewed data change accompanied by its exact witness
ledger rows and a successful `just validate-error-blocks` run. Classifiers and
ancestry reconciliation emit candidates for review; they never rewrite the
canonical module.

## The sweeps

Four sweeps under `scripts/analysis/`, sharing
`scripts/analysis/_sweep_common.py`, audit archived populations for additional
error blocks. Each re-verifies full proof of work per row and writes a dated report to
`results/analysis/error-blocks/`, including negative results.

Current Huntercoin/Xaya sweeps read the Kraft classified families from the
ordinary `<chain-archive>/<chain>/classified/` layout. Set
`ERROR_BLOCKS_CHAIN_ARCHIVE_ROOT` to that private chain root for SSH reads;
`--chain-archive-root` instead selects a local `<root>/<chain>/<filename>` mirror.
Completeness floors use the current source buckets: Huntercoin 78 stale and
150,853 unknown rows; Xaya 44 source-labelled stale and 19,294 unknown rows.
Accepted-loader floors are 78 and 42 respectively, retaining the two catalogued
Xaya body-invalid parents only in the source-labelled bucket. The dated reports
below remain historical reference snapshots.

- **Rejected-row sweep** (`sweep_error_blocks_rejected_rows.py`;
  [report](../results/analysis/error-blocks/rejected-rows-report.md)):
  re-examined all 45 `REJECTED:` rows across 8 reachable classified
  inventories. Found the 717,696 block — rejected for an `nBits` mismatch, yet
  meeting the canonical expected target at a retarget boundary — which was
  promoted into the dataset as `nbits_retarget_not_applied`. No other new
  error blocks.
- **Time-rule sweep** (`sweep_error_blocks_time_rule.py`;
  [report](../results/analysis/error-blocks/time-rule-report.md)): applied the
  time rules to stale-classified and BIP34-height unknown rows across 19
  inventories. Found **0** `time_below_mtp` violations among
  trustworthy-height candidates (the 946,213 class does not recur in the
  historical inventories) and resolved all 15 `time_beyond_future_limit` flags
  as late-mined, not future-dated (**0** violations) — establishing that the
  future-limit rule is not mechanically re-checkable offline.
- **Version/BIP sweep** (`sweep_error_blocks_version_bip.py`;
  [report](../results/analysis/error-blocks/version-bip-report.md)):
  proactively applied the minimum-version and BIP34 rules to every catalogued
  stale candidate across 45 inventories, including rows currently accepted as
  VALID stales. Found **0** new error blocks: every full-PoW violation is
  already catalogued, and no accepted VALID stale is an error block.
- **Coinbase-form sweep** (`sweep_error_blocks_coinbase_form.py`;
  [report](../results/analysis/error-blocks/coinbase-form-report.md)): applied
  the coinbase scriptSig 2–100 length and BIP34 height-serialization rules
  across 45 inventories. Confirmed the single
  `coinbase_scriptsig_length_above_100` member (277,975) is real: across
  32,661 full-PoW candidates it is the only distinct above-100 block (two
  observations of it within the swept corpus, via devcoin and ixcoin; the
  committed observation ledger records three witnesses of 277,975, adding
  namecoin), and no below-2 case exists anywhere in the corpus.

All four committed reports predate the 30 August Namecoin refresh that added 24
accepted direct rows, so their no-new-error-block conclusions have not been
re-run against the refreshed population.

## Per-chain views

`scripts/reports/report_error_blocks_by_chain.py` reads the consolidated
dataset and writes per-chain observation views under
`results/analysis/error-blocks/by-chain/` — one CSV per chain, keyed off
`source_chains` / `source_child_observations`, so a row appears in each chain
recorded against it. These are generated diagnostics for readability, not
committed loader inputs; regenerate them with `just error-blocks-report`.

`source_chains` records the inventories a catalogue row was admitted from, not
a complete census of every chain whose classifier encountered the block.
Height 717,696 is the worked example: its `source_chains` is `emercoin|syscoin`
because the 2026-07-30 rejected-rows sweep catalogued it from those two
inventories, yet that sweep's 2026-08-04 amendment re-derived the identical
header from Elastos's inventory, and `docs/chains/elastos.md` records the same
rejection independently. Absence from `source_chains` is therefore not evidence
that a chain never observed or routed the block, and neither is absence from
`error_block_observations.csv`, which additionally requires an authenticated
durable child identity.

## Relationship to other categories

`error_block` stays on the primary `classification` axis, distinct from
`stale`, `unknown`, `stale_descendant`, and `near`. See
[research contracts](research-contracts.md#research-semantics). Adding
`error_block` is a breaking vocabulary change for the merge-mining-monitor
importer and its ported relevance classifier; renames and additions must land
in lockstep with the monitor (see [`upstreaming.md`](upstreaming.md)).
