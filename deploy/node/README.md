# Running the AIPC Node in containers

`compose.yml` starts the Node and PostgreSQL on one machine for evaluation.

```sh
cd deploy/node
cp .env.example .env          # set the two passwords
docker compose up --build -d
docker compose cp node:/pki/ca.crt ./ca.crt
curl --cacert ca.crt https://localhost:48721/health
```

What happens on first start, in order: a private CA and two certificates are created (`pki`),
a Charter authority key and the Node's decision key are generated (`keys`), PostgreSQL starts
with TLS and creates the low-privilege role `aipc_node`, the schema is migrated with the
administrative account (`migrate`), and the Node starts with the low-privilege one.

To use the API, create a session and send its token as `Authorization: Bearer <token>`:

```sh
docker compose exec node aipc-node session-create alice "$(openssl rand -hex 32)" \
  "$(( $(date +%s) + 3600 ))" policy_admin
```

The token is the second argument; only its hash is stored.

## What this is not

It is an evaluation setup. For production, change at least this:

- The Charter authority's secret key is generated next to the Node here. Generate it where
  Charters are issued (`aipc-authority-keys keygen`) and give the Node only the trust file.
- Bring certificates from your own CA instead of the one created in the `pki` volume.
- The Node port is published on `127.0.0.1` only. Publishing it wider is a decision, not a
  default.
- Back up the `db` volume; the `keys` volume holds the decision signing key (see
  `aipc-authority-keys rotate` for replacing it).

## Image

`Dockerfile` builds `aipc-node` and `aipc-authority-keys` and runs as uid 10001. Configuration
is by environment (`AIPC_DB_*`, `AIPC_NODE_TLS_*`, `AIPC_AUTHORITY_TRUST_FILE`,
`AIPC_DECISION_KEY_FILE`, `AIPC_DECISION_TRUST_FILE`); the Node refuses to listen in plaintext
or to reach PostgreSQL without verified TLS unless the address is loopback.
