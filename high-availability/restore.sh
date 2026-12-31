#!/bin/sh
# Puts an opened backup into an empty cluster. scripts/restore.sh calls this. The backup can come
# from a cluster, or from one server that ran the same version: this is also how to move to a
# cluster. Its tables are made anew as replicated ones, and only the data comes from the backup.
set -eu
work=${1:?}
databases=$(cat "$work/databases")
. ./high-availability/databases.sh
[ -n "$clickhouse" ] && [ -n "$postgres" ] || { echo "Start the databases first, and run this where one of each runs." >&2; exit 1; }

[ "$(query "SELECT 1")" = 1 ] || { echo "$clickhouse does not answer yet. Try again in a minute." >&2; exit 1; }
for database in $databases; do
    if [ "$(query "SELECT count() FROM system.databases WHERE name = '$database'")" != 0 ]; then
        echo "$database exists. A backup goes only into an empty cluster. See docs/HIGH_AVAILABILITY.md." >&2
        exit 1
    fi
done
if [ "$(sql "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" != 0 ]; then
    echo "PostgreSQL is not empty. A backup goes only into an empty cluster." >&2
    exit 1
fi
[ -f "$work/postgres.dump" ] || { echo "This backup does not hold PostgreSQL." >&2; exit 1; }

databases_do exec -T "$postgres" sh -c \
    'exec pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-privileges --exit-on-error' < "$work/postgres.dump"
# After PostgreSQL, because that knows the tenants, and each has databases of its own.
docker compose run --rm migrate
databases_do --progress quiet cp "$work/clickhouse.zip" "$clickhouse:/backups/restore.zip" > /dev/null
databases_do exec -T -u root "$clickhouse" chown clickhouse:clickhouse /backups/restore.zip
for database in $databases; do
    query "TRUNCATE TABLE IF EXISTS $database.schema_migrations"  # the backup brings its own
done
list=$(echo "$databases" | sed 's/^/DATABASE /' | paste -sd, -)
query "RESTORE $list FROM Disk('backups', 'restore.zip')
       SETTINGS allow_different_database_def = 1, allow_different_table_def = 1, allow_non_empty_tables = 1" > /dev/null
databases_do exec -T "$clickhouse" rm -f /backups/restore.zip
docker compose run --rm migrate
docker compose up -d
echo "Restored. The other server copies the data now: high-availability/status.sh shows when it is done."
