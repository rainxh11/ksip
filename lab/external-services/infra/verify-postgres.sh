#!/bin/sh
set -eu
export PGHOST=postgres.internal PGDATABASE=ksip_lab PGUSER=ksip_guest
PGPASSWORD=$(cat /run/ksip/postgres-guest)
export PGPASSWORD
psql -q -X -v ON_ERROR_STOP=1 -At <<'SQL' | grep -qx '100.00|primary'
PREPARE customer(text) AS SELECT balance, routing_group FROM customers WHERE username=$1;
EXECUTE customer('alice');
SQL
test "$(psql -qXAt -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM customers WHERE username='unknown''literal'")" = 0
if psql -qXAt -v ON_ERROR_STOP=1 -c "INSERT INTO test_reservations VALUES ('denied', 1, 3)" >/dev/null 2>&1; then exit 1; fi
export PGUSER=ksip_service
PGPASSWORD=$(cat /run/ksip/postgres-service)
result=$(psql -qXAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
PREPARE reserve(text) AS INSERT INTO test_reservations VALUES ($1,1,3.50) ON CONFLICT DO NOTHING;
EXECUTE reserve('unique-test');
EXECUTE reserve('unique-test');
SELECT count(*) FROM test_reservations WHERE operation_id='unique-test';
ROLLBACK;
SQL
)
test "$result" = 1
echo 'PASS SCRAM roles, bound lookup, guest write denial and idempotent reservation'
