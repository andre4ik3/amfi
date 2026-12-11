#!/bin/sh

set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)
OUT=build/pkg
ROOT="$OUT/root"
rm -rf "$OUT"
mkdir -p \
  "$ROOT/usr/local/bin" \
  "$ROOT/usr/local/share/bash-completion/completions" \
  "$ROOT/usr/local/share/zsh/site-functions" \
  "$ROOT/usr/local/share/fish/vendor_completions.d" \
  "$ROOT/Library/AMFI/Exceptions" \
  "$ROOT/Library/LaunchDaemons"

cargo build --release
install -m 0755 target/release/amfi "$ROOT/usr/local/bin/amfi"
codesign --force --sign "${CODESIGN_ID:--}" "$ROOT/usr/local/bin/amfi"
install -m 0644 pkg/dev.andre4ik3.amfi.plist "$ROOT/Library/LaunchDaemons/dev.andre4ik3.amfi.plist"
chmod 0755 "$ROOT/Library/AMFI" "$ROOT/Library/AMFI/Exceptions"

target/release/amfi completions bash > "$ROOT/usr/local/share/bash-completion/completions/amfi.bash"
target/release/amfi completions fish > "$ROOT/usr/local/share/fish/vendor_completions.d/amfi.fish"
target/release/amfi completions zsh > "$ROOT/usr/local/share/zsh/site-functions/_amfi"

pkgbuild --root "$ROOT" --scripts pkg/scripts \
    --identifier dev.andre4ik3.amfi --version "$VERSION" \
    --install-location / --ownership recommended "$OUT/amfi-component.pkg"

# SIP check plugin
bundle="pkg/PlugIns/SIPCheck.bundle"
mkdir -p "$bundle/Contents/MacOS"
xcrun clang -fobjc-arc -bundle \
  -framework AppKit -framework InstallerPlugins \
  "pkg/SIPCheck/Pane.m" "pkg/SIPCheck/Section.m" "pkg/SIPCheck/CSR.m" -o "$bundle/Contents/MacOS/SIPCheck"

codesign --force --sign - "$bundle"
codesign --verify --strict "$bundle"

productbuild \
  --distribution pkg/distribution.xml \
  --resources pkg/Resources \
  --plugins pkg/PlugIns \
  --package-path "$OUT" \
  "$OUT/amfi.pkg"

if [ -n "${PRODUCTSIGN_ID:-}" ]; then
    productsign --sign "$PRODUCTSIGN_ID" "$OUT/amfi.pkg" "$OUT/amfi-signed.pkg"
    echo "signed: $OUT/amfi-signed.pkg"
fi
echo "built:  $OUT/amfi.pkg"
