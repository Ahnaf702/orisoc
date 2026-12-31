#!/bin/sh
# Writes the settings of Alertmanager from .env and starts it. Messages about the platform itself go
# out from here, past everything that OriSOC does on its own, so they arrive also when it is down.
set -eu
umask 077
config=/tmp/alertmanager.yml
fail() { echo "alertmanager: $1" >&2; exit 1; }
quoted() { printf "'%s'" "$(printf %s "$1" | sed "s/'/''/g")"; }

email="" webhook=""
if [ -n "${MONITORING_EMAIL_TO:-}" ]; then
  [ -n "${SMTP_HOST:-}" ] && [ -n "${SMTP_FROM:-}" ] || fail "MONITORING_EMAIL_TO needs SMTP_HOST and SMTP_FROM"
  email=yes
fi
if [ -n "${MONITORING_WEBHOOK_URL:-}" ]; then
  printf %s "$MONITORING_WEBHOOK_URL" > /tmp/webhook
  webhook=yes
fi
printf %s "${SMTP_PASSWORD:-}" > /tmp/password
printf %s "${MONITORING_HEARTBEAT_URL:-}" > /tmp/heartbeat

{
  echo "global: {resolve_timeout: 5m}"
  echo "route:"
  echo "  receiver: people"
  echo "  group_by: [alertname]"
  echo "  group_wait: 30s"
  echo "  group_interval: 5m"
  echo "  repeat_interval: 12h"
  echo "  routes:"
  # Always on. A service outside that no longer hears it knows that this server is gone.
  echo "    - matchers: [alertname = Heartbeat]"
  if [ -n "${MONITORING_HEARTBEAT_URL:-}" ]; then
    echo "      receiver: heartbeat"
    echo "      group_wait: 0s"
    echo "      group_interval: 1m"
    echo "      repeat_interval: 1m"
  else
    echo "      receiver: nobody"
  fi
  echo "receivers:"
  echo "  - name: nobody"
  if [ -n "${MONITORING_HEARTBEAT_URL:-}" ]; then
    echo "  - name: heartbeat"
    echo "    webhook_configs: [{url_file: /tmp/heartbeat, send_resolved: false}]"
  fi
  echo "  - name: people"
  if [ -n "$email" ]; then
    echo "    email_configs:"
    echo "      - to: $(quoted "$MONITORING_EMAIL_TO")"
    echo "        from: $(quoted "$SMTP_FROM")"
    echo "        smarthost: $(quoted "$SMTP_HOST:${SMTP_PORT:-587}")"
    echo "        send_resolved: true"
    case "${SMTP_SECURITY:-starttls}" in
      none) echo "        require_tls: false" ;;
      tls) echo "        require_tls: false"; echo "        force_implicit_tls: true" ;;
      *) echo "        require_tls: true" ;;
    esac
    if [ -n "${SMTP_USER:-}" ]; then
      echo "        auth_username: $(quoted "$SMTP_USER")"
      echo "        auth_password_file: /tmp/password"
    fi
    [ -z "${SMTP_CA_FILE:-}" ] || echo "        tls_config: {ca_file: $(quoted "$SMTP_CA_FILE")}"
  fi
  if [ -n "$webhook" ]; then
    echo "    webhook_configs: [{url_file: /tmp/webhook, send_resolved: true}]"
  fi
} > "$config"

[ "${1:-}" = check ] && exec amtool check-config "$config"
exec alertmanager --config.file="$config" --storage.path=/alertmanager --cluster.listen-address= \
  --web.external-url="${MONITORING_URL:-http://127.0.0.1:9093}"
