REVOKE ALL ON DATABASE ksip_lab FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE ROLE ksip_guest LOGIN CONNECTION LIMIT 6;
CREATE ROLE ksip_service LOGIN CONNECTION LIMIT 6;
-- These are fresh hex-only fixtures. Keep the passwords out of psql arguments.
DO $setup$
BEGIN
    EXECUTE format('ALTER ROLE ksip_guest PASSWORD %L', pg_read_file('/private/guest'));
    EXECUTE format('ALTER ROLE ksip_service PASSWORD %L', pg_read_file('/private/service'));
END
$setup$;
GRANT CONNECT ON DATABASE ksip_lab TO ksip_guest, ksip_service;
GRANT USAGE ON SCHEMA public TO ksip_guest, ksip_service;
CREATE TABLE customers (
    id bigint PRIMARY KEY, username text UNIQUE NOT NULL,
    balance numeric(12,2) NOT NULL, routing_group text NOT NULL
);
INSERT INTO customers VALUES
    (1, 'alice', 100.00, 'primary'), (2, 'blocked', 0.00, 'denied');
CREATE TABLE test_reservations (
    operation_id text PRIMARY KEY, customer_id bigint REFERENCES customers(id) NOT NULL,
    amount numeric(12,2) NOT NULL CHECK (amount > 0)
);
GRANT SELECT ON customers TO ksip_guest, ksip_service;
GRANT SELECT, INSERT ON test_reservations TO ksip_service;
ALTER ROLE ksip_guest SET statement_timeout = '2s';
ALTER ROLE ksip_service SET statement_timeout = '2s';
