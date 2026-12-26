#!/bin/sh
# Isolated driver checks, without a Docker socket or real SIP services.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/deploy/lab/suites"
cp deploy/lab/run-tests.sh "$root/deploy/lab/"
cd "$root"
export PATH="$root/bin:$PATH" KSIP_LAB_SERVER_IMAGE=ksip:fixture
export KSIP_LAB_OLD_SERVER_IMAGE=ksip:older KSIP_LAB_GENERATIONS="$root"
cat > bin/docker <<'SH'
#!/bin/sh
case "$1 $2" in
    'compose version') echo 'fixture' ;;
    'image inspect') if [ -e changed ]; then echo changed; else echo fixed; fi ;;
    *) exit 99 ;;
esac
SH
chmod 755 bin/docker
for suite in basic media deferred cluster reference fault load services; do
    cat > "deploy/lab/suites/$suite.sh" <<'SH'
#!/bin/sh
set -eu
name=$(basename "$0" .sh)
[ "$(basename "$KSIP_LAB_OUTPUT")" = "$name" ]
[ -z "$(ls -A "$KSIP_LAB_OUTPUT")" ]
case "$COMPOSE_PROJECT_NAME" in ksip-*-"$name") ;; *) exit 98;; esac
echo "$name" >> attempts
if [ "$name" = "${FAIL_CASE:-}" ]; then exit 23; fi
if [ "$name" = "${CHANGE_CASE:-}" ]; then touch changed; fi
SH
done
run() {
    expected=$1; shift
    rc=0
    sh deploy/lab/run-tests.sh "$@" > driver.log 2>&1 || rc=$?
    if [ "$expected" != "$rc" ]; then cat driver.log; exit 1; fi
}
run 2 --suite unknown
run 2 --suite
run 2 --suite basic extra
[ ! -e attempts ]
run 0 --suite all
first=$(awk '/^Evidence /{print $2}' driver.log)
[ "$(cat "$first/status")" = exit=0 ]
[ "$(cat "$first/server-image")" = fixed ]
[ "$(tr '\n' ' ' < attempts)" = 'basic media deferred cluster reference fault ' ]
[ "$(grep -c ' 0$' "$first/results")" = 6 ]
: > attempts
run 0 --suite load
[ "$(cat attempts)" = load ]
grep -qx 'load 0' "$(awk '/^Evidence /{print $2}' driver.log)/results"
: > attempts
run 0 --suite services
[ "$(cat attempts)" = services ]
: > attempts
export FAIL_CASE=deferred
run 23 --suite all
second=$(awk '/^Evidence /{print $2}' driver.log)
[ "$first" != "$second" ]
[ "$(cat "$first/status")" = exit=0 ]
[ "$(cat "$second/status")" = exit=23 ]
[ "$(tr '\n' ' ' < attempts)" = 'basic media deferred ' ]
unset FAIL_CASE
export CHANGE_CASE=basic
run 1 --suite basic
grep -qx 'basic 1' "$(awk '/^Evidence /{print $2}' driver.log)/results"
echo 'PASS runner arguments, suite order, fresh output, early failure and release drift'
