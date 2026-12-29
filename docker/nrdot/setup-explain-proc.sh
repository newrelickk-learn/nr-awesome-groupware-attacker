#!/bin/bash
# NR DB360 Query Performance用 explain_statementプロシージャをMySQLに作成するスクリプト
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

DB_ROOT=$(grep ^DB_ROOT_PASS "$COMPOSE_DIR/.env" | cut -d= -f2)
DB_USER=$(grep ^DB_USERNAME "$COMPOSE_DIR/.env" | cut -d= -f2)

for ENTRY in \
  "nr-awesome-groupware-db-base:groupware" \
  "nr-awesome-groupware-db-base:performance_schema" \
  "nr-awesome-groupware-db-ext-lv1:groupware_ext_lv1" \
  "nr-awesome-groupware-db-ext-lv1:performance_schema" \
  "nr-awesome-groupware-db-ext-lv2:groupware_ext_lv2" \
  "nr-awesome-groupware-db-ext-lv2:performance_schema"; do

  CONTAINER=$(echo "$ENTRY" | cut -d: -f1)
  SCHEMA=$(echo "$ENTRY" | cut -d: -f2)
  echo "--- $SCHEMA on $CONTAINER ---"

  docker exec "$CONTAINER" mysql -uroot -p"$DB_ROOT" "$SCHEMA" \
    -e "DROP PROCEDURE IF EXISTS explain_statement;" 2>&1

  docker exec "$CONTAINER" mysql -uroot -p"$DB_ROOT" "$SCHEMA" \
    --delimiter='//' \
    -e "CREATE DEFINER='root'@'%' PROCEDURE explain_statement(IN q TEXT)
SQL SECURITY DEFINER
BEGIN
  SET @nr_explain_sql = CONCAT('EXPLAIN FORMAT=JSON ', q);
  PREPARE nr_explain_stmt FROM @nr_explain_sql;
  EXECUTE nr_explain_stmt;
  DEALLOCATE PREPARE nr_explain_stmt;
END//" 2>&1

  docker exec "$CONTAINER" mysql -uroot -p"$DB_ROOT" \
    -e "GRANT EXECUTE ON PROCEDURE ${SCHEMA}.explain_statement TO '${DB_USER}'@'%'; FLUSH PRIVILEGES;" 2>&1

  docker exec "$CONTAINER" mysql -uroot -p"$DB_ROOT" \
    -e "SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='${SCHEMA}' AND ROUTINE_NAME='explain_statement';" 2>&1

  echo "Done: $SCHEMA"
done

echo "ALL PROCEDURES DONE"
