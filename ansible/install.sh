#!/bin/sh
# Install or upgrade Eventscope on this Ubuntu server.
#
#   cp vars.example.yml vars.yml     # change the values
#   sudo ./install.sh                # further arguments go to ansible-playbook
#
# Ansible itself goes into the folder .venv here, because the version in Ubuntu 22.04 is too old.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ]; then
    echo "Run this with sudo." >&2
    exit 1
fi
if [ ! -f vars.yml ]; then
    echo "Create vars.yml first: cp vars.example.yml vars.yml" >&2
    exit 1
fi
if [ ! -x .venv/bin/ansible-playbook ]; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv
    python3 -m venv .venv
    .venv/bin/pip install --quiet "ansible-core>=2.17,<3"
fi
.venv/bin/ansible-playbook -i inventory.example.ini site.yml -e @vars.yml "$@"
.venv/bin/ansible-playbook -i inventory.example.ini verify.yml
