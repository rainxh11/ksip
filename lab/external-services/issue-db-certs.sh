#!/bin/sh
set -eu
umask 077
if [ -f /client/db-ready ]; then exit 0; fi
openssl req -x509 -nodes -newkey rsa:2048 -keyout /tmp/key.pem -out /client/db-ca.pem \
  -days 1 -subj /CN=KSIP-Data-Lab -addext basicConstraints=critical,CA:true 2>/dev/null
issue() {
    openssl req -nodes -newkey rsa:2048 -keyout "/$1/key.pem" -out /tmp/cert.csr \
      -subj "/CN=$2.internal" 2>/dev/null
    printf 'subjectAltName=DNS:%s.internal\nextendedKeyUsage=serverAuth\n' "$2" >/tmp/extensions
    openssl x509 -req -in /tmp/cert.csr -CA /client/db-ca.pem -CAkey /tmp/key.pem \
      -set_serial "$3" -days 1 -out "/$1/cert.pem" -extfile /tmp/extensions 2>/dev/null
}
issue pg postgres 1
issue redis redis 2
cp /client/db-ca.pem /redis/ca.pem
chown 999 /pg/key.pem /pg/cert.pem /redis/key.pem /redis/cert.pem /redis/ca.pem
chown 10001 /client/db-ca.pem
touch /client/db-ready
