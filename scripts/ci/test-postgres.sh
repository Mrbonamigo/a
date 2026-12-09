#!/usr/bin/env bash
# Starts a throwaway PostgreSQL for the aipc-node-core integration tests, with TLS
# enabled through a freshly generated CA, and prints the env the tests read.
#
#   scripts/ci/test-postgres.sh <workdir> [port]
#
# Requires the PostgreSQL server binaries (initdb, pg_ctl) and openssl. Must not run
# as root (initdb refuses); CI runs it as the runner user.
set -euo pipefail

workdir="${1:?usage: test-postgres.sh <workdir> [port]}"
port="${2:-55432}"
bindir="${PG_BINDIR:-$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n1)}"
admin_password="adminpw"
node_password="nodepw"

mkdir -p "$workdir"
workdir="$(cd "$workdir" && pwd)"
tls="$workdir/tls"
data="$workdir/data"
mkdir -p "$tls"

# CA and a server certificate for localhost / 127.0.0.1.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj "/CN=aipc-test-ca" -keyout "$tls/ca.key" -out "$tls/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=localhost" -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > "$tls/ext.cnf"
openssl x509 -req -in "$tls/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
  -CAcreateserial -days 2 -extfile "$tls/ext.cnf" -out "$tls/server.crt" 2>/dev/null
chmod 600 "$tls/server.key"

printf '%s' "$admin_password" > "$workdir/pwfile"
"$bindir/initdb" -D "$data" -U pgadmin --pwfile="$workdir/pwfile" -A scram-sha-256 >/dev/null
cat >> "$data/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $port
unix_socket_directories = '$workdir'
ssl = on
ssl_cert_file = '$tls/server.crt'
ssl_key_file = '$tls/server.key'
CONF
"$bindir/pg_ctl" -D "$data" -l "$workdir/server.log" -w start >/dev/null

PGPASSWORD="$admin_password" "$bindir/psql" -X -q -h 127.0.0.1 -p "$port" -U pgadmin -d postgres \
  -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE aipc_node LOGIN PASSWORD '$node_password';
CREATE DATABASE aipc OWNER pgadmin;
SQL

cat <<ENV
AIPC_TEST_PG_PORT=$port
AIPC_TEST_PG_DB=aipc
AIPC_TEST_PG_ADMIN_USER=pgadmin
AIPC_TEST_PG_ADMIN_PASSWORD=$admin_password
AIPC_TEST_PG_NODE_PASSWORD=$node_password
AIPC_TEST_PG_TLS_ROOTCERT=$tls/ca.crt
ENV
