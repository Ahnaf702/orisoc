#!/bin/bash
# What a person does when the server of PostgreSQL that takes writes is gone.
#
#   high-availability/postgres-failover.sh status              who takes writes, and how far behind
#   high-availability/postgres-failover.sh promote SERVER      SERVER takes the writes from now on
#   high-availability/postgres-failover.sh rejoin SERVER       SERVER starts again as a copy
#
# SERVER is postgres1 or postgres2. There is no automatic failover on purpose: with two servers,
# neither can know whether the other one is dead or only out of reach, and two that both take
# writes would tear the cases of an incident apart.
set -euo pipefail
cd "$(dirname "$0")"
settings=(); [ ! -f ../.env ] || settings=(--env-file ../.env)
compose() { docker compose -f compose.yml "${settings[@]}" "$@"; }
ask() { compose exec -T "$1" sh -c 'psql -qtAX -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' - "$2" 2>/dev/null; }
other() { [ "$1" = postgres1 ] && echo postgres2 || echo postgres1; }
fail() { echo "$1" >&2; exit 1; }
server() { [[ "${1:-}" =~ ^postgres[12]$ ]] || fail "Name postgres1 or postgres2."; }

case "${1:-}" in
  status)
    for s in postgres1 postgres2; do
      case "$(ask "$s" 'SELECT pg_is_in_recovery()' || true)" in
        f) echo "$s takes writes. Copies: $(ask "$s" "SELECT coalesce(string_agg(client_addr || ' ' || state || ', ' || pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) || ' bytes behind', '; '), 'none') FROM pg_stat_replication")" ;;
        t) echo "$s is a copy. Last change $(ask "$s" "SELECT coalesce(extract(epoch FROM now() - pg_last_xact_replay_timestamp())::int || ' seconds ago', 'not known')")" ;;
        *) echo "$s does not answer" ;;
      esac
    done ;;
  promote)
    server "${2:-}"; old=$(other "$2")
    [ "$(ask "$2" 'SELECT pg_is_in_recovery()')" = t ] || fail "$2 is not a running copy."
    # The old one must not take writes any more, also when it only seemed to be gone. When its
    # computer cannot be reached, turn that computer off first, and set FENCED=yes.
    if [ "${FENCED:-no}" != yes ]; then
      compose stop -t 30 "$old"
      [ -z "$(compose ps -q --status running "$old")" ] || fail "$old still runs."
    fi
    [ "$(ask "$2" 'SELECT pg_promote(true, 60)')" = t ] || fail "$2 was not promoted."
    echo "$2 takes writes now. Keep $old off until you run: $0 rejoin $old" ;;
  rejoin)
    server "${2:-}"; new=$(other "$2")
    [ "$(ask "$new" 'SELECT pg_is_in_recovery()')" = f ] || fail "$new does not take writes."
    echo "The data of $2 is replaced by a copy of $new. What only $2 has is moved to a folder beside it."
    compose stop "$2"
    compose run --rm --no-deps -T --entrypoint /bin/bash "$2" -c \
      '[ ! -d "$PGDATA" ] || mv "$PGDATA" "$PGDATA.before-$(date +%Y%m%d%H%M%S)"'
    ask "$new" "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = '$2' AND NOT active" || true
    # The role in compose.yml is only for the first start, so it is given here.
    ROLE_OF=$2; compose run -d --rm --no-deps --name "rejoin-$2" -e ROLE=standby -e PRIMARY="$new" \
      --entrypoint /bin/bash "$2" -c 'set -e; sed "s/^exec .*/exit 0/; /^  -c /d" /start.sh > /tmp/copy.sh; bash /tmp/copy.sh' >/dev/null
    docker wait "rejoin-$ROLE_OF" >/dev/null 2>&1 || true
    compose up -d --no-deps "$2"
    for _ in $(seq 60); do
      [ "$(ask "$2" 'SELECT pg_is_in_recovery()' || true)" = t ] && { echo "$2 is a copy again."; exit 0; }
      sleep 1
    done
    fail "$2 did not become a copy. Look at: docker compose -f $PWD/compose.yml logs $2" ;;
  *) sed -n '2,13s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
