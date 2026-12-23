#!/bin/bash
# Starts an empty chain with every hardfork active, and a single block producer that holds the money.
set -e
mkdir -p /data
cat > /data/chain.json <<JSON
{
  "genesis_time": $(date +%s),
  "hardfork_schedule": [{ "hardfork": 28, "block_num": 1 }],
  "init_witnesses": [],
  "init_supply": 200000000000,
  "hbd_init_supply": 10000000000,
  "initial_vesting": { "hive_amount": 100000000000, "vests_per_hive": 1800 }
}
JSON
# Hive nodes send no CORS headers; public ones sit behind a proxy like this too.
cat > /etc/nginx/sites-enabled/default <<'NGINX'
server {
  listen 8091;
  location / {
    add_header Access-Control-Allow-Origin * always;
    add_header Access-Control-Allow-Headers * always;
    if ($request_method = OPTIONS) { return 204; }
    proxy_pass http://127.0.0.1:8090;
  }
}
NGINX
nginx
# The key is the public one every Hive testnet build starts with (the hash of "init_key").
exec hived --data-dir=/data --alternate-chain-spec=/data/chain.json --shared-file-size=1G \
  --plugin=witness --plugin=database_api --plugin=block_api --plugin=condenser_api --plugin=network_broadcast_api \
  --plugin=rc_api --plugin=transaction_status_api --webserver-http-endpoint=127.0.0.1:8090 \
  --enable-stale-production --required-participation=0 --witness='"initminer"' \
  --private-key=5JNHfZYKGaomSFvd4NUdQ9qMcEAC43kujbfjueTHpVapX1Kzq2n
