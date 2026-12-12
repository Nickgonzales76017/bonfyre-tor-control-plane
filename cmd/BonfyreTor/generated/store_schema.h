/* Generated from schemas/storage/stores by scripts/compile-store-schemas.sh. Do not edit. */
#ifndef BONFYRE_STORE_SCHEMA_CMD_BONFYRETOR_H
#define BONFYRE_STORE_SCHEMA_CMD_BONFYRETOR_H
/* cmd/BonfyreTor/src/main.c */
#define BF_STORE_TOR_SERVICES \
    "CREATE TABLE IF NOT EXISTS tor_services(name TEXT PRIMARY KEY,dir TEXT NOT NULL,service_id TEXT NOT NULL,hostname TEXT NOT NULL,target TEXT NOT NULL,created_at TEXT NOT NULL);" \
    "CREATE TABLE IF NOT EXISTS tor_auth(service TEXT NOT NULL,person TEXT NOT NULL,pubkey_b64 TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(service,person));"
#endif
