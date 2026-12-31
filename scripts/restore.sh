#!/bin/sh
# Replace all data with a backup from scripts/backup.sh.
#
#   ./scripts/restore.sh backups/orisoc-20261225T023000Z.tar.gpg [--yes]
#   ./scripts/restore.sh FILE --check       only test whether the backup is complete
#
# BACKUP_PASSPHRASE_FILE  the passphrase of an encrypted backup
#
# A .zip file from version 0.2 works too. It holds only ClickHouse, so cases, assets and the
# other data in PostgreSQL stay as they are.
#
# The collector keeps receiving during the restore. Its logs wait on disk and are added after.
# The present data stays until the restore has worked, so there must be room for both.
set -eu
file=${1:?Usage: $0 FILE [--yes | --check]}
[ -f "$file" ] || { echo "$file does not exist." >&2; exit 1; }
file=$(cd "$(dirname "$file")" && pwd)/$(basename "$file")
cd "$(dirname "$0")/.."
umask 077
setting() { sed -n "s/^$1=//p" .env 2> /dev/null | tail -n 1; }

if [ -f "$file.sha256" ]; then
    (cd "$(dirname "$file")" && sha256sum --check --quiet "$(basename "$file").sha256")
fi
work=$(mktemp -d "$(dirname "$file")/.restore-XXXXXX")
trap 'rm -r "${work:?}"' EXIT
case "$file" in
    *.gpg)
        passphrase=${BACKUP_PASSPHRASE_FILE:-$(setting BACKUP_PASSPHRASE_FILE)}
        [ -s "${passphrase:-/nonexistent}" ] || { echo "Set BACKUP_PASSPHRASE_FILE to open this backup." >&2; exit 1; }
        gpg --batch --quiet --no-symkey-cache --pinentry-mode loopback --passphrase-file "$passphrase" \
            -o "$work/backup.tar" --decrypt "$file"
        tar -C "$work" -xf "$work/backup.tar"
        rm "$work/backup.tar" ;;
    *.tar) tar -C "$work" -xf "$file" ;;
    *.zip)
        cp "$file" "$work/clickhouse.zip"
        printf 'analytics\napp\n' > "$work/databases" ;;
    *) echo "$file is not a backup of OriSOC." >&2; exit 1 ;;
esac
case "$file" in *.zip) ;; *) (cd "$work" && sha256sum --check --quiet SHA256SUMS) ;; esac
databases=$(cat "$work/databases")
for database in $databases; do
    case "$database" in
        *[!a-z0-9_]*) echo "Unexpected database name in the backup." >&2; exit 1 ;;
        analytics | app | analytics_* | app_*) ;;
        *) echo "Unexpected database $database." >&2; exit 1 ;;
    esac
done
if [ "${2:-}" = --check ]; then
    echo "$(basename "$file") is complete. It holds $(echo "$databases" | paste -sd' ' -)$([ ! -f "$work/postgres.dump" ] || echo ' and PostgreSQL')."
    exit 0
fi
if [ "${2:-}" != --yes ]; then
    printf 'This replaces all events, alerts, cases, users and settings with %s.\nType "restore" to go on: ' "$(basename "$file")"
    read -r answer
    [ "$answer" = restore ] || { echo "Nothing was changed."; exit 1; }
fi
case "$(setting COMPOSE_FILE)" in
    *docker-compose.cluster.yml*) ./high-availability/restore.sh "$work"; exit ;;
esac

query() {
    docker compose exec -T clickhouse sh -c \
        'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --multiquery --query "$1"' sh "$1"
}
exists() { [ "$(query "SELECT count() FROM system.databases WHERE name = '$1'")" = 1 ]; }
postgres() { docker compose exec -T postgres sh -c 'exec psql -v ON_ERROR_STOP=1 -qAt -U "$POSTGRES_USER" -d postgres -c "$1"' sh "$1"; }
pg_exists() { [ "$(postgres "SELECT count(*) FROM pg_database WHERE datname = '$1'")" = 1 ]; }

docker compose up -d --wait clickhouse postgres
for database in $databases; do
    if exists "${database}_before_restore"; then
        echo "${database}_before_restore exists, so an earlier restore was interrupted. See docs/BACKUP_RESTORE.md." >&2
        exit 1
    fi
done
if pg_exists orisoc_before_restore; then
    echo "orisoc_before_restore exists in PostgreSQL, so an earlier restore was interrupted. See docs/BACKUP_RESTORE.md." >&2
    exit 1
fi
docker compose stop backend detector inputs
docker compose --progress quiet cp "$work/clickhouse.zip" clickhouse:/backups/restore.zip > /dev/null
docker compose exec -T -u root clickhouse chown clickhouse:clickhouse /backups/restore.zip

# The collector writes to its disk spool while it may not insert. "migrate" gives the right back.
for database in $databases; do
    case "$database" in
        analytics*) query "REVOKE INSERT ON $database.security_events FROM orisoc_ingest${database#analytics}" 2> /dev/null || true ;;
    esac
done

undo() {
    echo "The restore failed. Putting the earlier data back." >&2
    for database in $databases; do
        if exists "${database}_before_restore"; then
            query "DROP DATABASE IF EXISTS $database SYNC; RENAME DATABASE ${database}_before_restore TO $database"
        fi
    done
    if pg_exists orisoc_before_restore; then
        postgres "DROP DATABASE IF EXISTS orisoc WITH (FORCE)"
        postgres "ALTER DATABASE orisoc_before_restore RENAME TO orisoc"
    fi
    docker compose exec -T clickhouse rm -f /backups/restore.zip
    docker compose run --rm migrate || true
    docker compose up -d
    exit 1
}
for database in $databases; do
    if exists "$database"; then
        query "RENAME DATABASE $database TO ${database}_before_restore" || undo
    fi
done
list=$(echo "$databases" | sed 's/^/DATABASE /' | paste -sd, -)
query "RESTORE $list FROM Disk('backups', 'restore.zip')" > /dev/null || undo
docker compose exec -T clickhouse rm -f /backups/restore.zip

if [ -f "$work/postgres.dump" ]; then
    postgres "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'orisoc'" > /dev/null || true
    postgres "ALTER DATABASE orisoc RENAME TO orisoc_before_restore" || undo
    postgres "CREATE DATABASE orisoc" || undo
    # "migrate" sets the rights of the application account again, with the present password.
    docker compose exec -T postgres sh -c \
        'exec pg_restore -U "$POSTGRES_USER" -d orisoc --no-owner --no-privileges --exit-on-error' < "$work/postgres.dump" || undo
fi

# Applies newer migrations, and the passwords of this installation.
docker compose run --rm migrate || undo
for database in $databases; do
    query "DROP DATABASE IF EXISTS ${database}_before_restore SYNC"
done
postgres "DROP DATABASE IF EXISTS orisoc_before_restore WITH (FORCE)"
docker compose up -d
echo "Restored $(basename "$file")."
