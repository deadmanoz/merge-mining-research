#!/bin/sh
set -eu
# Replace this table in a single nft transaction; preserve Docker and other rules.
test -s /etc/nftables.d/mmr-legacy-isolation.nft
rules=$(cat /etc/nftables.d/mmr-legacy-isolation.nft)
{
    if /usr/sbin/nft list table inet mmr_legacy_isolation >/dev/null 2>&1; then
        printf '%s\n' 'delete table inet mmr_legacy_isolation'
    fi
    printf '%s\n' "$rules"
} | /usr/sbin/nft -f -
