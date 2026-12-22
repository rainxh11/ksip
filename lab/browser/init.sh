#!/bin/sh
set -eu
umask 077
if [ -f /browser/ready ] && [ -f /ksip/server.key ] && [ -f /asterisk/pjsip.conf ]; then
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj '/CN=KSIP browser lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout ca.key -out ca.crt >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj '/CN=ksip.lab.invalid' -keyout server.key -out server.csr >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:ksip.lab.invalid' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
  -extfile server.ext -out server.crt >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj '/CN=KSIP browser lab Asterisk DTLS' -keyout dtls.key -out dtls.crt >/dev/null 2>&1
install -m 644 ca.crt /browser/ca.crt
install -m 644 server.crt /ksip/server.pem
install -m 600 -o 10001 -g 10001 server.key /ksip/server.key
# Mount points for the separately bound configuration and guest under read-only /lab.
install -m 644 /dev/null /ksip/ws.toml
install -m 644 /dev/null /ksip/ws.wasm
install -m 644 dtls.crt /asterisk/dtls.crt
install -m 600 -o 1000 -g 999 dtls.key /asterisk/dtls.key
for user in alice bob carol; do
  openssl rand -hex 24 > "/browser/$user"
  chmod 644 "/browser/$user"
done
{
  cat <<'EOF'
[transport-ws]
type=transport
protocol=ws
bind=0.0.0.0
EOF
  for pair in '1001 alice' '1002 bob' '1003 carol'; do
    set -- $pair
    password=$(cat "/browser/$2")
    cat <<EOF

[$1]
type=endpoint
transport=transport-ws
context=browser
disallow=all
allow=opus,ulaw
auth=auth-$1
aors=$1
webrtc=yes
direct_media=no
dtls_cert_file=/run/asterisk-secrets/dtls.crt
dtls_private_key=/run/asterisk-secrets/dtls.key
dtls_setup=actpass

[auth-$1]
type=auth
auth_type=userpass
username=$1
password=$password
realm=sip.lab.invalid

[$1]
type=aor
max_contacts=1
remove_existing=yes
EOF
  done
} > /asterisk/pjsip.conf
chown 1000:999 /asterisk/pjsip.conf
chmod 600 /asterisk/pjsip.conf
touch /browser/ready
