#!/bin/sh
# Run from a throwaway, writable Linux Docker copy of the CLI.
set -eu
repo=$1
for sdk in csharp rust go dart typescript; do
    template="templates/$sdk"
    sh "$template/stage.sh" "$repo" "$PWD/$template"
    rm "$template/stage.sh"
    test -s "$template/Dockerfile"
    test -s "$template/wit/router.wit"
    # The CLI embeds source only. Never include build directories or credentials.
    if find "$template" \( -name .env -o -name '*.pem' -o -name '*.key' -o -name .git -o -name target -o -name node_modules -o -name '*.wasm' -o -type l \) -print | grep -q .; then
        echo "Unexpected build or private files in $sdk" >&2
        exit 1
    fi
    cat > "$template/.dockerignore" <<'EOF'
.git
.env*
*.pem
*.key
*.pfx
out/
**/target/
**/node_modules/
**/bin/
**/obj/
.dart_tool/
EOF
done
