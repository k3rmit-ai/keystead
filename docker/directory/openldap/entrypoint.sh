#!/bin/sh
# Builds a fresh test directory on every start (config, TLS, seed data)
# in new folders inside this throwaway container.
set -eu
cfg=/opt/keystead/run/slapd.d
db=/opt/keystead/run/data
mkdir -p "$cfg" "$db" /run/slapd
sed "s#@DB@#$db#" /opt/keystead/slapd.ldif > /opt/keystead/run/slapd.ldif
slapadd -n 0 -F "$cfg" -l /opt/keystead/run/slapd.ldif
chown -R openldap:openldap /opt/keystead/run /run/slapd

slapd -u openldap -g openldap -F "$cfg" -h "ldapi:///"
for _ in $(seq 1 50); do ldapwhoami -Y EXTERNAL -H ldapi:/// >/dev/null 2>&1 && break; sleep 0.2; done
ldapadd -Q -Y EXTERNAL -H ldapi:/// -f /opt/keystead/seed.ldif >/dev/null
kill "$(cat /run/slapd/slapd.pid)"
while [ -f /run/slapd/slapd.pid ]; do sleep 0.2; done

echo "OpenLDAP test directory ready"
exec slapd -d 0 -u openldap -g openldap -F "$cfg" -h "ldap:/// ldaps:///"
