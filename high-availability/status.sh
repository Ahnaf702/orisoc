#!/bin/sh
# Shows whether both copies of the databases are complete.
set -eu
cd "$(dirname "$0")/.."
. ./high-availability/databases.sh
[ -z "$clickhouse" ] || query "SELECT 'ClickHouse, seen from ' || '$clickhouse' || ': ' || toString(count()) || ' tables, '
    || toString(countIf(active_replicas < 2)) || ' without a second copy, ' || toString(countIf(is_readonly))
    || ' read-only, ' || toString(sum(queue_size)) || ' parts to copy, ' || toString(max(absolute_delay))
    || ' seconds behind' FROM system.replicas"
exec ./high-availability/postgres-failover.sh status
