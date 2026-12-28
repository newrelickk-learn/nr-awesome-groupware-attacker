#!/bin/bash
# performance_schemaのconsumersを有効化するスクリプト
# query sample収集に必要なevents_statements_history_longを有効化
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

DB_ROOT=$(grep ^DB_ROOT_PASS "$COMPOSE_DIR/.env" | cut -d= -f2)

for CONTAINER in \
  "nr-awesome-groupware-db-base" \
  "nr-awesome-groupware-db-ext-lv1" \
  "nr-awesome-groupware-db-ext-lv2"; do

  echo "--- $CONTAINER ---"

  docker exec "$CONTAINER" mysql -uroot -p"$DB_ROOT" performance_schema -e \
    "UPDATE setup_consumers SET enabled='YES'
     WHERE name IN (
       'events_statements_history_long',
       'events_statements_history',
       'events_statements_current'
     );
     SELECT name, enabled FROM setup_consumers WHERE name LIKE '%statements%';" 2>&1

  echo "Done: $CONTAINER"
done

echo "ALL CONSUMERS ENABLED"
