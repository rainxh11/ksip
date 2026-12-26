#!/bin/sh
# Source after the caller starts the adapters and supplies compose().
set -eu
compose exec -T rest python3 /lab/adapter/check.py
compose exec -T postgres-adapter python3 /lab/adapter/grant_check.py
compose exec -T mariadb-adapter python3 /lab/adapter/grant_check.py
compose stop postgres mariadb
compose exec -T rest python3 /lab/adapter/check.py outage
compose up -d --no-deps --wait --wait-timeout 120 postgres mariadb
compose restart rest postgres-adapter mariadb-adapter
compose up -d --no-deps --wait --wait-timeout 120 rest postgres-adapter mariadb-adapter
