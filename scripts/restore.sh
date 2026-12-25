#!/bin/sh
# Replace all data with a backup from scripts/backup.sh.
#
#   ./scripts/restore.sh backups/eventscope-20261225T023000Z.zip [--yes]
#
# The collector keeps receiving during the restore. Its logs wait on disk and are added after.
# The present data stays until the restore has worked, so there must be room for both.
set -eu
file=${1:?Usage: $0 FILE [--yes]}
[ -f "$file" ] || { echo "$file does not exist." >&2; exit 1; }
file=$(cd "$(dirname "$file")" && pwd)/$(basename "$file")
cd "$(dirname "$0")/.."

if [ -f "$file.sha256" ]; then
    (cd "$(dirname "$file")" && sha256sum --check --quiet "$(basename "$file").sha256")
fi
if [ "${2:-}" != --yes ]; then
    printf 'This replaces all events, alerts, users and settings with %s.\nType "restore" to go on: ' "$(basename "$file")"
    read -r answer
    [ "$answer" = restore ] || { echo "Nothing was changed."; exit 1; }
fi

query() {
    docker compose exec -T clickhouse sh -c \
        'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --multiquery --query "$1"' sh "$1"
}
exists() { [ "$(query "SELECT count() FROM system.databases WHERE name = '$1'")" = 1 ]; }

docker compose up -d --wait clickhouse
for database in analytics app; do
    if exists "${database}_before_restore"; then
        echo "${database}_before_restore exists, so an earlier restore was interrupted. See docs/BACKUP.md." >&2
        exit 1
    fi
done
docker compose stop backend detector
docker compose cp "$file" clickhouse:/backups/restore.zip > /dev/null
docker compose exec -T -u root clickhouse chown clickhouse:clickhouse /backups/restore.zip

# The collector writes to its disk spool while it may not insert. "migrate" gives the right back.
query "REVOKE INSERT ON analytics.security_events FROM eventscope_ingest" || true

undo() {
    echo "The restore failed. Putting the earlier data back." >&2
    for database in analytics app; do
        if exists "${database}_before_restore"; then
            query "DROP DATABASE IF EXISTS $database SYNC; RENAME DATABASE ${database}_before_restore TO $database"
        fi
    done
    docker compose exec -T clickhouse rm -f /backups/restore.zip
    docker compose run --rm migrate || true
    docker compose up -d
    exit 1
}
for database in analytics app; do
    if exists "$database"; then
        query "RENAME DATABASE $database TO ${database}_before_restore" || undo
    fi
done
query "RESTORE DATABASE analytics, DATABASE app FROM Disk('backups', 'restore.zip')" > /dev/null || undo
docker compose exec -T clickhouse rm -f /backups/restore.zip

# Applies newer migrations, and the passwords of this installation.
docker compose run --rm migrate || undo
for database in analytics app; do
    query "DROP DATABASE IF EXISTS ${database}_before_restore SYNC"
done
docker compose up -d
echo "Restored $(basename "$file")."
