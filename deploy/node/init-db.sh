#!/bin/sh
# Runs once, when the PostgreSQL data volume is created: the Node's own low-privilege role.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -v node_password="$AIPC_DB_PASSWORD" <<'SQL'
CREATE ROLE aipc_node LOGIN PASSWORD :'node_password';
SQL
