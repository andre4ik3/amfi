#!/bin/sh
# Build amfi.pkg (unsigned by default).
#
#   CODESIGN_ID     identity for the binary (default: - , ad-hoc). Ad-hoc is
#                   enough for the amfid poke and for SIP-off machines.
#   PRODUCTSIGN_ID  "Developer ID Installer: …" to sign the .pkg (optional).
#                   Notarization is optional too — SIP-off hosts have Gatekeeper
#                   off anyway, so an unsigned CLI install works for them.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)
OUT=build/pkg
ROOT="$OUT/root"
rm -rf "$OUT"
mkdir -p "$ROOT/usr/local/bin" "$ROOT/Library/LaunchDaemons" "$ROOT/Library/AMFI/Exceptions"

cargo build --release
install -m 0755 target/release/amfi "$ROOT/usr/local/bin/amfi"
codesign --force --sign "${CODESIGN_ID:--}" "$ROOT/usr/local/bin/amfi"
install -m 0644 pkg/dev.andre4ik3.amfi.plist "$ROOT/Library/LaunchDaemons/dev.andre4ik3.amfi.plist"
chmod 0755 "$ROOT/Library/AMFI" "$ROOT/Library/AMFI/Exceptions"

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
  "$OUT/amfi-$VERSION.pkg"

if [ -n "${PRODUCTSIGN_ID:-}" ]; then
    productsign --sign "$PRODUCTSIGN_ID" "$OUT/amfi-$VERSION.pkg" "$OUT/amfi-$VERSION-signed.pkg"
    echo "signed: $OUT/amfi-$VERSION-signed.pkg"
fi
echo "built:  $OUT/amfi-$VERSION.pkg"
