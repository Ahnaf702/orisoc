#!/bin/sh
# Check a running installation on this machine from end to end: a test message goes in by
# syslog, and has to come out of ClickHouse. Needs no account of the web app.
set -u
cd "$(dirname "$0")/.." || exit 1
failed=0
setting() { sed -n "s/^$1=//p" "${ENV_FILE:-.env}" 2>/dev/null | tail -n 1; }
result() {
    if [ "$1" = 0 ]; then echo "ok    $2"; else echo "FAIL  $2"; failed=$((failed + 1)); fi
}

health() {
    id=$(docker compose ps -q "$1" 2>/dev/null)
    [ -n "$id" ] && docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null
}
databases="clickhouse postgres"
query() {
    docker compose exec -T clickhouse sh -c \
        'exec clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "$1"' sh "$1"
}
case "$(setting COMPOSE_FILE)" in
    *docker-compose.cluster.yml*)
        . ./high-availability/databases.sh
        databases=
        [ -n "$clickhouse" ] && [ -n "$postgres" ]; result $? "databases of the cluster run here" ;;
esac
for service in $databases backend frontend collector detector inputs; do
    state=$(health "$service")
    tries=0
    while [ "$state" = starting ] && [ "$tries" -lt 60 ]; do
        sleep 2
        tries=$((tries + 1))
        state=$(health "$service")
    done
    [ "$state" = healthy ]; result $? "$service is healthy$([ "$state" = healthy ] || echo ", it is ${state:-not running}")"
done

case "$(setting COMPOSE_FILE)" in
    *tls*) port=$(setting HTTPS_PORT); url="https://127.0.0.1:${port:-443}" ;;
    *) port=$(setting HTTP_PORT); url="http://127.0.0.1:${port:-8080}" ;;
esac
# -k: the certificate is for the public name, not for 127.0.0.1.
curl -ksf --max-time 10 "$url/" | grep -q '<div id="root">'; result $? "web app answers at $url"
[ "$(curl -ks --max-time 10 -o /dev/null -w '%{http_code}' "$url/api/v1/auth/me")" = 401 ]
result $? "API answers and asks for a sign-in"

port=$(setting SYSLOG_PORT)
marker="verify-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
python3 - "${port:-5514}" "$marker" <<'PY'
import socket, sys
port, marker = int(sys.argv[1]), sys.argv[2]
message = f"<14>1 - orisoc-verify verify - - - {marker}".encode()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.sendto(message, ("127.0.0.1", port))
with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
    tcp.sendall(message + b"\n")
PY
result $? "test messages sent to port ${port:-5514}"
found=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    found=$(query "SELECT count() FROM analytics.security_events WHERE host = 'orisoc-verify' AND position(raw, '$marker') > 0" 2>/dev/null)
    [ "$found" = 2 ] && break
    sleep 1
done
[ "$found" = 2 ]; result $? "UDP and TCP messages are stored (${found:-0} of 2)"

if [ "$failed" = 0 ]; then echo "Everything works."; else echo "$failed checks failed. See docs/TROUBLESHOOTING.md."; fi
[ "$failed" = 0 ]
