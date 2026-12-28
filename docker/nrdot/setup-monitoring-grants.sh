#!/bin/bash
# NR DB360 Query Performance用 監視ユーザーへの権限付与スクリプト
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

DB_ROOT=$(grep ^DB_ROOT_PASS "$COMPOSE_DIR/.env" | cut -d= -f2)
DB_USER=$(grep ^DB_USERNAME "$COMPOSE_DIR/.env" | cut -d= -f2)

for ENTRY in \
  "nr-awesome-groupware-db-base" \
  "nr-awesome-groupware-db-ext-lv1" \
  "nr-awesome-groupware-db-ext-lv2"; do

  echo "--- $ENTRY ---"

  docker exec "$ENTRY" mysql -uroot -p"$DB_ROOT" -e \
    "GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO '${DB_USER}'@'%';
     GRANT SELECT ON performance_schema.* TO '${DB_USER}'@'%';
     GRANT UPDATE ON performance_schema.setup_consumers TO '${DB_USER}'@'%';
     FLUSH PRIVILEGES;" 2>&1

  echo "Done: $ENTRY"
done

echo "ALL GRANTS DONE"
