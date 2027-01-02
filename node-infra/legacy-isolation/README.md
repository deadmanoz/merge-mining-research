# Terracoin and Qbit isolation

The `compose.hardened.yml` overlays contain the retained daemons while they
serve confirmed-block collectors. They do not fix inherited protocol bugs.
Keep the original images, archival flags and existing databases. Blocks-only
operation disables unconfirmed transaction relay; consumers needing a mempool
require a separate compatibility review.

## Private selections

For Terracoin select
`COMPOSE_FILE=docker-compose.yml:compose.live.yml:compose.hardened.yml`.
Set `TERRACOIN_BRIDGE_CIDR`, `TERRACOIN_BRIDGE_GATEWAY` and
`LEGACY_MONITOR_CIDR` alongside the existing private RPC client/bind variables.
For Qbit select `COMPOSE_FILE=docker-compose.yml:compose.hardened.yml`, with
`QBIT_BRIDGE_CIDR` and `QBIT_BRIDGE_GATEWAY`. Choose unused subnets after
inspecting Docker, LAN, VPN and routing inventories. The host bridge names
`mmr-trc` and `mmr-qbit` are reserved for these profiles.

Qbit's private config must allow only loopback, the collector address,
the development collector subnet and its dedicated bridge gateway. Keep
authenticated RPC, wildcard binding inside the container, and one private
host publish address. Terracoin's command supplies these restrictions and
binds its existing config read-only over the data mount. The gateway exception
supports Docker's host proxy; host administrators remain trusted.

The root filesystems and config binds are read-only. The existing datadirs
remain writable for validation and indexing. Both containers have no Linux
capabilities, cannot gain privileges, and retain Docker's default seccomp and
AppArmor policy. Memory, CPU, PIDs, temporary files and console logs are bounded.
These limits contain resource use; a peer can still cause a node outage.

## Host network policy

Render `policy.nft.in` into a private file, substituting `@RPC_BIND@`,
`@COLLECTOR_IP@` and `@MONITOR_CIDR@` with validated IPv4 inputs. All deployments
sharing this policy use the same host RPC address and collector selections.
Review the result and run `sudo nft --check -f <rendered-policy>` on Linux.
Install it as `/etc/nftables.d/mmr-legacy-isolation.nft`, install
`load-policy.sh` as `/usr/local/sbin/mmr-legacy-isolation-load`, and install
the service under `/etc/systemd/system/` with root ownership.

The policy owns only `inet mmr_legacy_isolation`. It denies initiated access
from either bridge to the host, private IPv4 ranges, other containers and
IPv6. It permits public IPv4 TCP peers and replies to authorised RPC requests.
Public TCP is deliberately not restricted to the default peer port because
existing peers use non-default ports. Docker's embedded DNS remains available.
Network ingress to published RPC accepts only the configured collectors.
Host-originated connections, including other containers using host networking,
remain outside that ingress boundary and still require RPC authentication.
No peer port is published.

Install a Docker service drop-in with `Requires=mmr-legacy-isolation.service`
and `After=mmr-legacy-isolation.service`, then reload systemd and enable the
isolation service. A policy failure will prevent Docker startup; validate
the service and preserve other existing Docker dependencies. No Docker restart
is required for this installation. Use a temporary systemd rollback timer for
the first application, establish a fresh SSH connection and verify both
collector paths before cancelling it. Never flush the host firewall.

## Sequential acceptance and recovery

1. Save private selections/configs, container inspection and the retained
   images. Record historical raw-block and indexed-transaction hashes.
2. Stop only the selected node gracefully. Wait for its successful exit,
   flush the data filesystem, capture a fresh snapshot and verify off-host
   replication before recreation. Follow the host's shared-storage runbook.
3. Install the host policy before starting the isolated profile. Run
   `just config`, then Terracoin `just adopt` or Qbit `just up`. Neither builds
   nor pulls. Do not combine the hardened and offline overlays.
4. Verify actual process capabilities/no-new-privileges, read-only root and
   config mounts, resource limits, authenticated RPC, peers and tip progress.
   Compare the recorded historical block and transaction bytes, index state,
   and successful downstream polling before proceeding to the other node.
5. From each node's network namespace, verify public peers work and benign
   connection attempts to host, LAN, overlay and another container are denied.
   Check filter counters and both development and production consumers.

For rollback, stop only that node, restore its prior private selections and
config, and recreate it with the retained image. Do not revert a shared disk
or zvol while other nodes are writing. If data restoration is needed, clone
the stopped-node snapshot and recover only that node's directory. Remove the
Docker service drop-in before disabling the policy service; delete only its
owned nft table when neither hardened bridge requires it. Keep kernel CVE
filters and unrelated Docker rules intact. Boot-order acceptance remains a
separate check at the next authorised host reboot.
