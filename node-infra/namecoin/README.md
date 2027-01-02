# Namecoin Core

This workspace builds Namecoin Core 32.0 from the signed `nc32.0` release at
commit `d542944055817d0c194cabd74ae547b25d39f245`. Upstream published this source
release without binary assets. The image uses Ubuntu 24.04, runs as UID/GID
1000, and supplies the daemon and CLI for the existing populated datadir.

Obtain the [commit archive](https://github.com/namecoin/namecoin-core/archive/d542944055817d0c194cabd74ae547b25d39f245.tar.gz)
as the ignored `source.tar.gz` in this directory. Verify the `nc32.0` tag
signature and the archive SHA-256
`64c4e77f95a3a06eba3b448985cb755ccf109550742ce46b2633bd255a876505`
before building. The tag's verified primary signing-key fingerprint is
`1142850E6DFF65BA63D688A8B2492AC4A7330737` (Daniel Kraft).

The Dockerfile checks the archive hash, compiles a release build with SQLite
wallet and ZMQ support, and runs CTest plus the AuxPoW mining, invalid-PoW,
name-registration and name-reorg functional tests. GUI and multiprocess IPC
are disabled; the retained service uses the monolithic daemon. Build-only
compiler, CMake, Python venv and test dependencies stay out of the runtime
image. This source build is not a claim of Guix reproducibility.

Only `Dockerfile` and `source.tar.gz` enter the build context. Never copy a
node datadir, config, wallet, cookie or `.env` into the archive. Keep existing
private binary archives immutable; the pre-upgrade image and stopped-state
backup are the recovery path for an upgrade, not a binary-only downgrade.

## Private selections

Copy `.env.example` to a private `.env` and set `NAMECOIN_IMAGE`,
`NAMECOIN_CONTAINER_NAME`, `NAMECOIN_DATA_DIR`, and
`NAMECOIN_CONFIG_FILE` to the reviewed target selections. The data and config
bind sources must already exist. Compose uses `create_host_path: false`, so a
missing or misspelled source fails instead of creating an empty node path.

The default `NAMECOIN_RESTART_POLICY=no` keeps the historical container parked
between explicit runs. Change it to `unless-stopped` only after live-cutover
acceptance. The Compose file uses Linux host networking, daemon foreground
mode, `/data` as the datadir, and the read-only `/config/namecoin.conf` bind.

Before any startup, review the private config for the copied state. Remove
source-only `datadir`, `conf`, P2P bind/listen, and RPC bind/allow settings that
refer to the old host or ports. The offline overlay supplies no-peer and
loopback RPC flags, but multi-valued config entries can remain effective unless
the old entries are removed from the reviewed config. Do not use `just init`,
`-reindex`, `-prune`, or import commands on the preserved datadir.

## Build and retained operation

Run `just build` to compile and test the pinned release. After that image is
ready and the populated datadir plus
reviewed config are in place, render first:

```sh
just config
docker compose up -d --no-build --pull never
just status
just rpc getblockcount
# Verify recorded block anchors before parking the node.
just stop
```

For offline historical reads, set
`COMPOSE_FILE=docker-compose.yml:compose.offline.yml` in the private `.env`,
rerun `just config`, and use the same start/read/stop sequence. The initial
`docker compose up -d --no-build --pull never` creates the retained container;
later runs use `just start`. `just stop` uses an unlimited Compose stop timeout
and preserves the container and datadir. No node is started by `just config`,
`just build`, or a networkless image probe without production mounts.
`just build` runs temporary regtest nodes inside the build for qualification.

The historical Namecoin extraction uses the existing block-file workflow and
the same mounted config/datadir for any later RPC identity checks. Keep raw
extracts and derived outputs in the private archive; this workspace only
defines the reproducible runtime.
