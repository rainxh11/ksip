#!/bin/sh
# Stage a self-contained SDK starter from a positive list of source files.
set -eu
root=$1
out=$2
sdk=$3
dir="$root/sdks/$sdk"
shared="$root/sdks/js-component"
mkdir -p "$out/component" "$out/wit"
cp "$shared"/adapter.c "$shared"/isolation.c "$shared"/compile.sh "$shared"/tools.sh "$out/component/"
cp "$root/wit/router.wit" "$out/wit/"
sed -n '1s/$/ AS language/p' "$dir/Dockerfile" > "$out/Dockerfile"
case "$sdk" in
    typescript)
        cp "$dir"/package*.json "$dir"/tsconfig.json "$dir"/compile.sh "$out/"
        mkdir -p "$out/src" "$out/example" "$out/tests"
        cp "$dir/src/"*.ts "$out/src/"
        cp "$dir/example/"*.ts "$out/example/"
        cp "$dir/tests/"*.cjs "$out/tests/"
        cat >> "$out/Dockerfile" <<'EOF'
WORKDIR /opt/ksip
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts && npm rebuild esbuild
COPY src /src/src
COPY example /src/example
COPY tests /src/tests
COPY tsconfig.json compile.sh /src/
RUN --network=none sh /src/compile.sh && node --test /src/tests/*.test.cjs
EOF
        ;;
    dart)
        cp "$dir"/pubspec.yaml "$dir"/pubspec.lock "$out/"
        for sub in lib example test; do
            mkdir -p "$out/$sub"
            cp "$dir/$sub/"*.dart "$out/$sub/"
        done
        cat >> "$out/Dockerfile" <<'EOF'
WORKDIR /src
COPY pubspec.yaml pubspec.lock ./
RUN dart pub get --enforce-lockfile
COPY lib lib
COPY example example
COPY test test
RUN --network=none dart analyze && dart run test/policy_test.dart \
    && mkdir /out && dart compile js -O2 --no-source-maps -o /out/policy.js example/main.dart
EOF
        ;;
    *) exit 2 ;;
esac
cat "$shared/Dockerfile.inc" >> "$out/Dockerfile"
test -f "$out/README.md" || cp "$root/tools/ksip-routing/templates/$sdk/README.md" "$out/"
# Bind-mounted worktrees may come from Windows.
find "$out" -type f -exec sed -i 's/\r$//' {} +
