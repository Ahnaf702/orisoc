# shellcheck shell=sh
# Read by scripts/backup.sh, high-availability/restore.sh and status.sh, from the main folder.
# Finds the databases of the cluster that run on this computer.
databases_do() { docker compose -f high-availability/compose.yml --env-file .env "$@"; }
sql() { databases_do exec -T "$postgres" sh -c 'exec psql -v ON_ERROR_STOP=1 -qAt -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh "$1"; }
query() {
    databases_do exec -T "$clickhouse" sh -c \
        'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$1"' sh "$1"
}
running=$(databases_do ps --services --status running)
clickhouse=$(echo "$running" | grep '^clickhouse' | head -n 1) || clickhouse=
postgres=
for candidate in $(echo "$running" | grep '^postgres'); do
    postgres=$candidate
    # The one that takes writes, when it is here. A copy can be read too.
    [ "$(sql "SELECT pg_is_in_recovery()" 2> /dev/null)" != f ] || break
done
