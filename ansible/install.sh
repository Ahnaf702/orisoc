#!/bin/sh
# Install or upgrade OriSOC on this Ubuntu server.
#
#   nano inventory/group_vars/local.yml   # your settings, see local.yml.example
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
    .venv/bin/pip install --quiet -r requirements.txt
fi
# Ansible ignores its settings in a folder that everybody can write to, such as a share.
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
case "${1:-}" in
    deploy.yml | playbooks/*.yml) ;;
    *) set -- deploy.yml "$@" ;;
esac
.venv/bin/ansible-playbook -i inventory/hosts.ini "$@"
