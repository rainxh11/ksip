#!/bin/sh
set -eu
app_password=$(cat /run/pg-app/secret)
export KSIP_LAB_READER_PASSWORD="$app_password"
if ! psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v ON_ERROR_STOP=1 > /dev/null 2>&1 <<'SQL'
\getenv app_password KSIP_LAB_READER_PASSWORD
CREATE ROLE labreader LOGIN PASSWORD :'app_password';
REVOKE ALL ON DATABASE ksip FROM PUBLIC;
GRANT CONNECT ON DATABASE ksip TO labreader;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO labreader;
CREATE TABLE public.routes (extension text PRIMARY KEY, decision text NOT NULL CHECK (decision IN ('allow','deny')));
INSERT INTO public.routes (extension, decision) VALUES ('101','allow'), ('104','deny');
GRANT SELECT ON public.routes TO labreader;
SQL
then
  echo 'PostgreSQL fixture initialization failed' >&2
  exit 1
fi
