-- This database is per test. Only the harness can reach its socket.
REVOKE ALL ON DATABASE postgres FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE ROLE directory_reader LOGIN CONNECTION LIMIT 4;
CREATE ROLE directory_control LOGIN CONNECTION LIMIT 1;
GRANT CONNECT ON DATABASE postgres TO directory_reader, directory_control;
CREATE SCHEMA directory;
GRANT USAGE ON SCHEMA directory TO directory_reader, directory_control;
CREATE TABLE directory.accounts (
    tenant text NOT NULL,
    uri text NOT NULL,
    device text NOT NULL,
    username text NOT NULL,
    password text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant, uri, device)
);
INSERT INTO directory.accounts (tenant, uri, device, username) VALUES
    ('blue', 'sip:m-alice@local.sip', 'browser', 'm-alice.blue'),
    ('green', 'sip:m-alice@local.sip', 'browser', 'm-alice.green'),
    ('blue', 'sip:m-alice@local.sip', 'desk', 'd-alice.blue'),
    ('blue', 'sip:m-bob@local.sip', 'browser', 'm-bob.blue');
CREATE VIEW directory.active WITH (security_barrier=true) AS
    SELECT tenant, uri, device, username, password
    FROM directory.accounts
    WHERE enabled AND tenant = 'blue' AND uri = 'sip:m-alice@local.sip' AND device = 'browser';
GRANT SELECT ON directory.active TO directory_reader;
ALTER ROLE directory_reader SET default_transaction_read_only = on;
-- A separate test principal can rotate or suspend just this synthetic record.
CREATE FUNCTION directory.change(enabled boolean) RETURNS boolean
LANGUAGE SQL SECURITY DEFINER SET search_path = pg_catalog AS $$
    UPDATE directory.accounts SET enabled = $1, password = replace(gen_random_uuid()::text, '-', '')
    WHERE tenant = 'blue' AND uri = 'sip:m-alice@local.sip' AND device = 'browser'
    RETURNING true;
$$;
REVOKE ALL ON FUNCTION directory.change(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION directory.change(boolean) TO directory_control;
