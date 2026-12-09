#!/bin/sh
# Evaluation PKI: one private CA, a certificate for PostgreSQL and one for the Node.
# Runs once per volume. A real deployment brings certificates from its own CA instead.
set -eu
cd /pki
if [ ! -f ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 365 \
    -subj "/CN=AIPC evaluation CA" -keyout ca.key -out ca.crt
  issue() { # name, subjectAltName
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$2" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile "$1.ext" -out "$1.crt"
    rm "$1.csr" "$1.ext"
  }
  issue db "DNS:db"
  issue node "DNS:localhost,DNS:node,IP:127.0.0.1"
fi
chmod 600 ./*.key
chmod 644 ./*.crt
chown 999:999 db.key      # postgres in the official image
chown 10001:10001 node.key
