#!/bin/sh
# Back up both databases into one file while everything keeps running.
#
#   ./scripts/backup.sh [folder]        default: ./backups
#
# KEEP_DAYS               delete backups of this script that are older (default 14, 0 keeps all)
# BACKUP_PASSPHRASE_FILE  encrypt with the passphrase in this file (GnuPG, AES-256). Without the
#                         passphrase nobody can read the backup, so keep a copy somewhere else.
# WITH_ENV=1              also put .env, with every secret, into the backup. Only when encrypted.
#
# Logs that wait on the collector's disk, and metrics of Prometheus, are not part of a backup.
set -eu
folder=${1:-backups}
mkdir -p "$folder"
folder=$(cd "$folder" && pwd)
cd "$(dirname "$0")/.."
umask 077
setting() { sed -n "s/^$1=//p" .env 2> /dev/null | tail -n 1; }
passphrase=${BACKUP_PASSPHRASE_FILE:-$(setting BACKUP_PASSPHRASE_FILE)}
if [ -n "$passphrase" ]; then
    [ -s "$passphrase" ] || { echo "The passphrase file $passphrase is missing or empty." >&2; exit 1; }
    command -v gpg > /dev/null || { echo "Install gnupg for encrypted backups." >&2; exit 1; }
elif [ "${WITH_ENV:-0}" = 1 ]; then
    echo "WITH_ENV=1 needs BACKUP_PASSPHRASE_FILE, because .env holds every secret." >&2
    exit 1
fi
name="orisoc-$(date -u +%Y%m%dT%H%M%SZ)"

case "$(setting COMPOSE_FILE)" in
    *docker-compose.cluster.yml*)
        . ./high-availability/databases.sh
        [ -n "$clickhouse" ] && [ -n "$postgres" ] || { echo "Run this where one of each database runs." >&2; exit 1; } ;;
    *)
        clickhouse=clickhouse postgres=postgres
        databases_do() { docker compose "$@"; }
        query() {
            docker compose exec -T clickhouse sh -c \
                'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$1"' sh "$1"
        } ;;
esac
work=$(mktemp -d "$folder/.backup-XXXXXX")
cleanup() {
    databases_do exec -T "$clickhouse" rm -f "/backups/${name:?}.zip" || true
    rm -r "${work:?}"
}
trap cleanup EXIT

mkdir "$work/content"
# PostgreSQL first: a case can then only point to alerts that are in the backup too.
databases_do exec -T "$postgres" sh -c 'exec pg_dump -U "$POSTGRES_USER" --format=custom orisoc' > "$work/content/postgres.dump"
# Every tenant has two databases.
databases=$(query "SELECT name FROM system.databases WHERE match(name, '^(analytics|app)(_[a-z0-9_]+)?\$') AND NOT endsWith(name, '_before_restore') ORDER BY name")
[ -n "$databases" ] || { echo "There are no databases to back up." >&2; exit 1; }
list=$(echo "$databases" | sed 's/^/DATABASE /' | paste -sd, -)
status=$(query "BACKUP $list TO Disk('backups', '$name.zip')" | cut -f2)
if [ "$status" != BACKUP_CREATED ]; then
    echo "ClickHouse did not finish the backup: $status" >&2
    exit 1
fi
databases_do --progress quiet cp "$clickhouse:/backups/$name.zip" "$work/content/clickhouse.zip" > /dev/null
echo "$databases" > "$work/content/databases"
if [ "${WITH_ENV:-0}" = 1 ]; then cp .env "$work/content/env"; fi

(cd "$work/content" && sha256sum -- * > "$work/SHA256SUMS" && mv "$work/SHA256SUMS" .)
if [ -n "$passphrase" ]; then
    file="$name.tar.gpg"
    tar -C "$work/content" -cf - . | gpg --batch --quiet --no-symkey-cache --pinentry-mode loopback \
        --passphrase-file "$passphrase" --symmetric --cipher-algo AES256 --compress-algo none -o "$work/$file"
    # Prove that it opens again before older backups are deleted.
    gpg --batch --quiet --no-symkey-cache --pinentry-mode loopback --passphrase-file "$passphrase" \
        --decrypt "$work/$file" | tar -tf - > /dev/null
else
    file="$name.tar"
    tar -C "$work/content" -cf "$work/$file" .
fi
mv "$work/$file" "$folder/$file"
(cd "$folder" && sha256sum "$file" > "$file.sha256")

keep=${KEEP_DAYS:-14}
if [ "$keep" -gt 0 ]; then
    find "$folder" -maxdepth 1 -type f -name 'orisoc-*Z.*' -mtime "+$keep" -delete
fi
echo "Saved $folder/$file ($(du -h "$folder/$file" | cut -f1))"
