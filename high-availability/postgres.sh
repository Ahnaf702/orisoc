#!/bin/bash
# Starts PostgreSQL as the server that takes writes, or as a copy of it. The role is only the first
# one: after a failover, the files in the data folder say who is what.
set -euo pipefail
data=${PGDATA:?}
if [ "${ROLE:?}" = standby ] && [ ! -s "$data/PG_VERSION" ]; then
  echo "standby: copying from $PRIMARY"
  until pg_isready -h "$PRIMARY" -U replicator -q; do sleep 2; done
  mkdir -p "$data"; chown postgres "$data"; chmod 700 "$data"
  # -R writes how to follow the primary, -C makes a slot, so nothing is dropped before it was read.
  gosu postgres env PGPASSWORD="${REPLICATION_PASSWORD:?}" pg_basebackup -h "$PRIMARY" \
    -U replicator -D "$data" -R -X stream -C -S "$(hostname | tr -c 'a-z0-9\n' _)" -c fast
fi
exec docker-entrypoint.sh postgres -c wal_level=replica -c max_wal_senders=5 \
  -c max_replication_slots=5 -c hot_standby=on -c wal_log_hints=on \
  -c max_slot_wal_keep_size=10GB -c synchronous_commit="${SYNCHRONOUS_COMMIT:-on}"
