#!/bin/sh
# Shows whether both copies of the databases are complete. Ends with 1 when they are not, so a
# timer or a monitoring agent can call it.
set -eu
cd "$(dirname "$0")/.."
. ./high-availability/databases.sh
[ -n "$clickhouse" ] && [ -n "$postgres" ] || { echo "One of the databases does not run here." >&2; exit 1; }
problems=$(query "SELECT countIf(active_replicas < 2 OR is_readonly OR absolute_delay > 300) FROM system.replicas")
query "SELECT 'ClickHouse, seen from $clickhouse: ' || toString(count()) || ' tables, '
    || toString(countIf(active_replicas < 2)) || ' without a second copy, ' || toString(countIf(is_readonly))
    || ' read-only, ' || toString(sum(queue_size)) || ' parts to copy, ' || toString(max(absolute_delay))
    || ' seconds behind' FROM system.replicas"
answer=$(./high-availability/postgres-failover.sh status)
echo "$answer"
[ "$problems" = 0 ] && echo "$answer" | grep -q "streaming"
