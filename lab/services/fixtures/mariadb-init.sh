#!/bin/sh
set -eu
app_password=$(cat /run/maria-app/secret)
if ! MYSQL_PWD=$(cat /run/maria-admin/secret) mariadb --protocol=socket -uroot ksip > /dev/null 2>&1 <<SQL
CREATE USER 'labreader'@'%' IDENTIFIED BY '$app_password';
CREATE TABLE routes (extension VARCHAR(16) PRIMARY KEY, decision VARCHAR(5) NOT NULL);
INSERT INTO routes (extension, decision) VALUES ('102','allow'), ('105','deny');
GRANT SELECT ON ksip.routes TO 'labreader'@'%';
SQL
then
  echo 'MariaDB fixture initialization failed' >&2
  exit 1
fi
