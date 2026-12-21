#!/bin/sh
# Test certificates for the directory integration tests (never for production).
#
# Two separate certificate authorities, so the tests can prove that each
# tenant's directory is checked against its own CA only:
#   ca-openldap signs the OpenLDAP server certificate,
#   ca-samba    signs the Samba AD server certificate.
#
# Usage: tools/directory/make-certs.sh [output directory]   (default var/directory-tls)
set -eu

out="${1:-var/directory-tls}"
mkdir -p "$out"
cd "$out"

make_ca() {
    name="$1"
    [ -f "$name.crt" ] && return 0
    openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj "/CN=Keystead test CA $name" \
        -keyout "$name.key" -out "$name.crt" 2>/dev/null
}

make_server() {
    name="$1" ca="$2"
    [ -f "$name.crt" ] && return 0
    cat > "$name.ext" <<EXT
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$name,DNS:localhost,IP:127.0.0.1,IP:127.0.0.2
EXT
    openssl req -newkey rsa:3072 -nodes -subj "/CN=$name" -keyout "$name.key" -out "$name.csr" 2>/dev/null
    openssl x509 -req -in "$name.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -days 30 \
        -extfile "$name.ext" -out "$name.crt" 2>/dev/null
    rm -f "$name.csr" "$name.ext"
}

make_ca ca-openldap
make_ca ca-samba
make_server openldap ca-openldap
make_server samba ca-samba
# The servers run as their own users inside the containers.
chmod 0644 ./*.crt ./*.key
echo "Test certificates in $out"
