#!/bin/sh
# Evaluation keys: a Charter authority and the Node's decision key, created once per volume.
# In production the authority's secret never sits next to the Node: generate it where
# Charters are issued and give the Node only the trust file.
set -eu
cd /keys
[ -f authority.secret.json ] || aipc-authority-keys keygen aipc-authority authority-1 authority.secret.json authority-trust.json
[ -f decision.secret.json ] || aipc-authority-keys keygen aipc-node decision-1 decision.secret.json decision-trust.json
chown 10001:10001 ./*.json
chmod 600 ./*.secret.json
