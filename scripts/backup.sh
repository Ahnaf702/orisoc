#!/bin/sh
# Back up both databases into one zip file while everything keeps running.
#
#   ./scripts/backup.sh [folder]        default: ./backups
#
# KEEP_DAYS   delete backups of this script that are older (default 14, 0 keeps all)
# WITH_ENV=1  also copy .env. It holds every secret, so protect the folder.
#
# Logs that wait in the collector's spool are not part of a backup.
set -eu
folder=${1:-backups}
mkdir -p "$folder"
folder=$(cd "$folder" && pwd)
cd "$(dirname "$0")/.."
umask 077
name="eventscope-$(date -u +%Y%m%dT%H%M%SZ)"

query() {
    docker compose exec -T clickhouse sh -c \
        'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$1"' sh "$1"
}
cleanup() {
    docker compose exec -T clickhouse rm -f "/backups/$name.zip" || true
    rm -f "$folder/$name.zip.partial"
}
trap cleanup EXIT

status=$(query "BACKUP DATABASE analytics, DATABASE app TO Disk('backups', '$name.zip')" | cut -f2)
if [ "$status" != BACKUP_CREATED ]; then
    echo "ClickHouse did not finish the backup: $status" >&2
    exit 1
fi
docker compose cp "clickhouse:/backups/$name.zip" "$folder/$name.zip.partial" > /dev/null
mv "$folder/$name.zip.partial" "$folder/$name.zip"
(cd "$folder" && sha256sum "$name.zip" > "$name.zip.sha256")
if [ "${WITH_ENV:-0}" = 1 ]; then cp .env "$folder/$name.env"; fi

keep=${KEEP_DAYS:-14}
if [ "$keep" -gt 0 ]; then
    find "$folder" -maxdepth 1 -type f -name 'eventscope-*Z.*' -mtime "+$keep" -delete
fi
echo "Saved $folder/$name.zip ($(du -h "$folder/$name.zip" | cut -f1))"
