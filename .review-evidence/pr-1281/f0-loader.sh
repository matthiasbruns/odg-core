#!/usr/bin/env bash
# F0 only, for a given platform: can any process start in the unmodified PR head image?
# Usage: PLATFORM=linux/amd64 ./f0-loader.sh   (CTR, SHA, WORK as in repro.sh)
# Reuses localhost/odg-core:pr1281-<sha8>-<arch> if it exists, otherwise builds it.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
SHA=${SHA:-ff037aa34b72b3e78ef99f9de4a8f3c320bdcc4b}
CTR=${CTR:-podman}
PLATFORM=${PLATFORM:-linux/amd64}
WORK=${WORK:-$(mktemp -d)}; mkdir -p "$WORK"
IMG=${IMG:-localhost/odg-core:pr1281-${SHA:0:8}-${PLATFORM#linux/}}

echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)  sha: $SHA  platform: $PLATFORM  runtime: $("$CTR" --version)"
if ! "$CTR" image exists "$IMG" 2>/dev/null && ! "$CTR" image inspect "$IMG" >/dev/null 2>&1; then
    rm -rf "$WORK/src" && mkdir -p "$WORK/src"
    git -C "$REPO" archive "$SHA" | tar -x -C "$WORK/src"
    (cd "$WORK/src" && ODG_CORE_LIBS_VERSION=0.0.0+pr1281 uv run --quiet python3 setup.py -q \
        bdist_wheel --dist-dir dist >/dev/null 2>&1)
    "$CTR" build --platform "$PLATFORM" --build-arg ODG_CORE_LIBS_VERSION=0.0.0+pr1281 \
        -t "$IMG" -f "$WORK/src/Dockerfile" "$WORK/src" > "$WORK/build-f0.log" 2>&1 \
        || { echo "build failed, see $WORK/build-f0.log"; exit 1; }
fi
echo "image: $IMG $("$CTR" image inspect --format '{{.Id}} {{.Architecture}}' "$IMG")"

c=$("$CTR" create --platform "$PLATFORM" "$IMG")
"$CTR" export "$c" > "$WORK/rootfs.tar"
"$CTR" rm -f "$c" >/dev/null
echo "ld-linux entries in image: $(tar -tf "$WORK/rootfs.tar" | grep ld-linux | tr '\n' ' ')"
tar -xOf "$WORK/rootfs.tar" usr/bin/python3.14 > "$WORK/python3.14"
echo "PT_INTERP of /usr/bin/python3.14: $(strings -n 8 "$WORK/python3.14" | grep -m1 -E '^/lib.*/ld-linux')"
for argv in "python3 -c print(1)" "/usr/bin/freshclam --version"; do
    printf '%s -> ' "$argv"
    # shellcheck disable=SC2086
    "$CTR" run --rm --platform "$PLATFORM" --entrypoint "${argv%% *}" "$IMG" ${argv#* } 2>&1 | tr -d '\n' | cut -c1-200
    echo
done
