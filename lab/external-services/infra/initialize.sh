#!/bin/sh
set -eu
umask 077
# Compose may restart a completed initializer. Never rotate individual
# credentials underneath a running server.
if [ -f /client/ready ]; then exit 0; fi
for path in /client/http-token /client/postgres-guest /client/postgres-service \
            /client/redis-guest /client/redis-service /pg/admin /redis/inspect; do
    openssl rand -hex 24 | tr -d '\n' > "$path"
    test "$(wc -c < "$path")" -eq 48
done
cp /client/http-token /http/token
cp /client/postgres-guest /pg/guest
cp /client/postgres-service /pg/service
{
    echo 'user default off'
    for role in guest service; do
        printf 'user ksip_%s on >%s ~ksip:* +get +set +incr +del +ttl +ping +hello +client|setinfo\n' "$role" "$(cat /client/redis-$role)"
    done
    printf 'user inspector on >%s ~ksip:* +get +set +ttl +ping\n' "$(cat /redis/inspect)"
} > /redis/users.acl
openssl req -x509 -nodes -newkey rsa:2048 -keyout /tmp/ca.key -out /client/ca.pem \
  -days 1 -subj /CN=KSIP-Lab -addext basicConstraints=critical,CA:true 2>/dev/null
openssl req -nodes -newkey rsa:2048 -keyout /http/key.pem -out /tmp/http.csr \
  -subj /CN=billing.internal 2>/dev/null
printf 'subjectAltName=DNS:billing.internal\nextendedKeyUsage=serverAuth\n' >/tmp/extensions
openssl x509 -req -in /tmp/http.csr -CA /client/ca.pem -CAkey /tmp/ca.key \
  -set_serial 1 -days 1 -out /http/cert.pem -extfile /tmp/extensions 2>/dev/null
chown -R 999 /pg /redis
chown -R 10001 /http /client
touch /client/ready
