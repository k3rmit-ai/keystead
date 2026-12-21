#!/bin/sh
# Provisions a fresh test domain on every start of this throwaway container,
# adds test users and groups, then runs the domain controller.
set -eu

conf=/etc/samba/smb.conf
mv "$conf" "$conf.orig" 2>/dev/null || true

samba-tool domain provision --realm=ACME.TEST --domain=ACME --server-role=dc \
    --dns-backend=NONE --adminpass='Admin-password-123!' --use-rfc2307 \
    --option="ldap server require strong auth = yes" \
    --option="acl_xattr:security_acl_name = user.NTACL" >/dev/null
# (NT ACLs in a user xattr: works in an unprivileged container.)

# TLS with the test CA; Samba insists on a private key only root can read.
tls=/var/lib/samba/private/keystead-tls
mkdir -p "$tls"
cp /tls/samba.crt /tls/ca-samba.crt "$tls/"
cp /tls/samba.key "$tls/samba.key"
chmod 0600 "$tls/samba.key"
sed -i "/^\[global\]/a\\
\ttls enabled = yes\\
\ttls keyfile = $tls/samba.key\\
\ttls certfile = $tls/samba.crt\\
\ttls cafile = $tls/ca-samba.crt" "$conf"

samba-tool domain passwordsettings set --complexity=off --min-pwd-length=8 --history-length=0 \
    --min-pwd-age=0 --max-pwd-age=0 >/dev/null

user() { # name given surname
    samba-tool user create "$1" "$1-password-123" --given-name="$2" --surname="$3" \
        --mail-address="$1@acme.test" >/dev/null
}
user keystead-reader Keystead Reader
user alice Alice Admin
user bob Bob Builder
user carol Carol Nested
user dave Dave Disabled
user erin Erin Expired
i=1
while [ "$i" -le 8 ]; do user "user0$i" User "0$i"; i=$((i + 1)); done

samba-tool user disable dave >/dev/null
# Expired yesterday-ish: accountExpires in Windows file time (2020-01-01).
ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null <<LDIF
dn: CN=Erin Expired,CN=Users,DC=acme,DC=test
changetype: modify
replace: accountExpires
accountExpires: 132223104000000000
LDIF

samba-tool group add keystead-admins >/dev/null
samba-tool group add it-operations >/dev/null
samba-tool group add helpdesk >/dev/null
samba-tool group addmembers keystead-admins alice >/dev/null
samba-tool group addmembers it-operations alice,bob,helpdesk >/dev/null
samba-tool group addmembers helpdesk carol >/dev/null

echo "Samba AD test domain ready"
exec samba --foreground --no-process-group
