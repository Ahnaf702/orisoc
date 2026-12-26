#!/bin/sh
# Install or upgrade OriSOC on this Ubuntu server.
#
#   nano inventory/group_vars/all.yml     # change the values
#   sudo ./install.sh                     # further arguments go to ansible-playbook
#   sudo ./install.sh playbooks/NAME.yml  # another playbook, for a server without Ansible
#
# Ansible itself goes into the folder .venv here, because the version in Ubuntu 22.04 is too old.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ]; then
    echo "Run this with sudo." >&2
    exit 1
fi
if [ ! -x .venv/bin/ansible-playbook ]; then
    apt-get update -q
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv
    python3 -m venv .venv
    .venv/bin/pip install --quiet "ansible-core>=2.17,<3"
fi
case "${1:-}" in
    playbooks/*.yml) ;;
    *) set -- playbooks/install.yml "$@" ;;
esac
.venv/bin/ansible-playbook -i inventory/hosts.ini "$@"
