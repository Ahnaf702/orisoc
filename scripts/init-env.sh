#!/bin/sh
# Create .env from .env.example, with a random value for every "change-me" placeholder.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
    echo ".env already exists, so nothing was changed." >&2
    exit 1
fi
umask 077
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *=change-me*)
            secret=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
            printf '%s=%s\n' "${line%%=*}" "$secret" ;;
        *) printf '%s\n' "$line" ;;
    esac
done < .env.example > .env
echo "Created .env with random secrets."
