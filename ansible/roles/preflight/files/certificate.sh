#!/bin/sh
# certificate.sh CERT KEY NAME: prints one problem, or nothing. Reads only.
cert=$1 key=$2 name=$3
[ -n "$cert" ] && [ -n "$key" ] || { echo "set both orisoc_tls_cert and orisoc_tls_key, or neither"; exit; }
# Ansible looks in the folder "files" of a playbook too.
for try in "$cert" "playbooks/$cert"; do [ -r "$try" ] && { cert=$try; break; }; done
for try in "$key" "playbooks/$key"; do [ -r "$try" ] && { key=$try; break; }; done
[ -r "$cert" ] || { echo "cannot read $cert"; exit; }
[ -r "$key" ] || { echo "cannot read $key"; exit; }
openssl x509 -in "$cert" -noout 2>/dev/null || { echo "$cert is not a certificate"; exit; }
of_cert=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)
of_key=$(openssl pkey -in "$key" -pubout -passin pass: 2>/dev/null)
[ -n "$of_key" ] || { echo "$key cannot be opened, or has a passphrase"; exit; }
[ "$of_cert" = "$of_key" ] || { echo "the key does not belong to the certificate"; exit; }
openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || { echo "the certificate has expired"; exit; }
openssl x509 -in "$cert" -noout -checkend 1209600 >/dev/null || { echo "the certificate expires within 14 days"; exit; }
case "$name" in
    *[!0-9.]*) openssl x509 -in "$cert" -noout -checkhost "$name" ;;
    *) openssl x509 -in "$cert" -noout -checkip "$name" ;;
esac | grep -q "does match" || echo "the certificate is not for $name"
