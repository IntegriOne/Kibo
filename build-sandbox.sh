#!/bin/sh
# Build and package the Kibo desktop application.
set -eu
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p kibo --bin kibo
case "$(uname -s)" in
    Darwin)
        /usr/bin/codesign --force --sign "${KIBO_SIGNING_IDENTITY:--}" \
            --identifier com.kibo.desktop --options runtime \
            target/release/kibo
        /usr/bin/codesign --verify --strict target/release/kibo
        ;;
    Linux) ;;
    *) echo "Unsupported host platform" >&2; exit 1 ;;
esac
mkdir -p dist
install -m 755 target/release/kibo dist/kibo
