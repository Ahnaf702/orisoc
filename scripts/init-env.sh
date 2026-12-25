#!/bin/sh
# Create .env from .env.example, with a random value for every "change-me" placeholder.
#
#   ./scripts/init-env.sh             create .env; stops when it exists
#   ./scripts/init-env.sh --update    after an upgrade: add settings that .env does not have yet,
#                                     or create it when there is none
#
# ENV_FILE names another file than .env.
set -eu
cd "$(dirname "$0")/.."
target=${ENV_FILE:-.env}
mode=${1:-create}
umask 077

value_of() {
    case "$1" in
        *=change-me*)
            secret=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
            printf '%s=%s\n' "${1%%=*}" "$secret" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

[ "$mode" != --update ] || [ -s "$target" ] || mode=create
case "$mode" in
    create)
        if [ -s "$target" ]; then
            echo "$target already exists, so nothing was changed. Use --update to add new settings." >&2
            exit 1
        fi
        while IFS= read -r line || [ -n "$line" ]; do
            value_of "$line"
        done < .env.example > "$target"
        echo "Created $target with random secrets." ;;
    --update)
        added=0
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in
                [A-Z]*=*)
                    name=${line%%=*}
                    if ! grep -q "^$name=" "$target"; then
                        [ "$added" -gt 0 ] || printf '\n# Added by init-env.sh --update\n' >> "$target"
                        value_of "$line" >> "$target"
                        added=$((added + 1))
                        echo "Added $name"
                    fi ;;
            esac
        done < .env.example
        echo "$added settings added to $target." ;;
    *)
        echo "Usage: $0 [--update]" >&2
        exit 2 ;;
esac
