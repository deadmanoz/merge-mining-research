# Syscoin Core

This workspace runs the upstream Linux `syscoind` and `syscoin-cli` v5.1.2
binaries. It does not compile Syscoin. The Dockerfile checks the exact binary
hashes during the image build and runs as UID/GID `1000:1000` on `linux/amd64`.

The [5.1.2 release](https://github.com/syscoin/syscoin/releases/tag/v5.1.2)
is a drop-in update for 5.1.0, including network-message validation fixes.
Verify `syscoin-5.1.2-x86_64-linux-gnu.tar.gz` against SHA-256
`cc4fb10d9c0794fc80c673db1636a7bc36892e3954facb94446db35070149e48`
before extracting its binaries. Upstream's `SHA256SUMS.asc` contains plain
hashes, not an OpenPGP signature; this pin relies on the official HTTPS
release channel.

The build context allowlist contains only `Dockerfile` and the two files under
the ignored `binaries/` directory. Populate that directory from the verified release
or private archive before building. Never put a datadir, config, wallet, cookie, or `.env`
in the build context.

The private archive and populated build binaries may share read-only hardlinks.
Never edit them in place. For another version, replace a build-context file with
a separate working copy and review the pinned hashes before building.

## Private selections

Copy `.env.example` to a private `.env` and set `SYSCOIN_IMAGE`,
`SYSCOIN_CONTAINER_NAME`, `SYSCOIN_DATA_DIR`, and `SYSCOIN_CONFIG_FILE` to the
reviewed target selections. The data and config bind sources must already
exist. Compose uses `create_host_path: false`, so a missing or misspelled
source fails instead of creating an empty node path.

The default `SYSCOIN_RESTART_POLICY=no` keeps the historical container parked
between explicit runs. Change it to `unless-stopped` only after live-cutover
acceptance. The Compose file uses Linux host networking, daemon foreground
mode, `/data` as the datadir, and the read-only `/config/syscoin.conf` bind.

Before any startup, review the private config for the copied state. Remove
source-only `datadir`, `conf`, P2P bind/listen, and RPC bind/allow settings that
refer to the old host or ports. The offline overlay supplies no-peer and
loopback RPC flags, but multi-valued config entries can remain effective unless
the old entries are removed from the reviewed config. Do not use `just init`,
`-reindex`, `-prune`, `-txindex`, or import commands on the preserved datadir.

The original native preflight records `getindexinfo` as empty despite older
documentation mentioning indexes. Preserve that state and do not add
`txindex`, reindexing, pruning, or other index-building flags in this runtime.

## Build and retained operation

After the exact image is loaded or built and the populated datadir plus
reviewed config are in place, render first:

```sh
just config
docker compose up -d --no-build --pull never
just status
just rpc getblockcount
just rpc getindexinfo
# Verify recorded block anchors before parking the node.
just stop
```

For offline historical reads, set
`COMPOSE_FILE=docker-compose.yml:compose.offline.yml` in the private `.env`,
rerun `just config`, and use the same start/read/stop sequence. The initial
`docker compose up -d --no-build --pull never` creates the retained container;
later runs use `just start`. `just stop` uses an unlimited Compose stop timeout
and preserves the container and datadir. No node is started by `just config`,
`just build`, or the harmless direct image probe `docker run --rm --network
none <image> --version`.

The historical Syscoin extraction uses the existing block-file workflow and
the same mounted config/datadir for any later RPC identity checks. Keep raw
extracts and derived outputs in the private archive; this workspace only
defines the reproducible runtime.
