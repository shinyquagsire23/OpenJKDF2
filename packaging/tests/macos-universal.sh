#!/bin/sh
# Exercise the distribution combiner with real Mach-O inputs on macOS.
set -eu
combine=$(cd "$(dirname "$0")/../.." && pwd)/combine_macos_appbundles.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'int main(void) { return 0; }\n' > main.c
printf 'int library(void) { return 0; }\n' > library.c
for arch in arm64 x86_64; do
    case $arch in
        arm64) bundle=OpenJKDF2.app ;;
        x86_64) bundle=OpenJKDF2_x86_64.app ;;
    esac
    bin=$bundle/Contents/MacOS
    mkdir -p "$bin"
    cat > "$bundle/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>openjkdf2-64</string>
<key>CFBundleIdentifier</key><string>org.openjkdf2.packaging-test</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
EOF
    xcrun clang -g -arch "$arch" main.c -o "$bin/openjkdf2-64"
    xcrun dsymutil "$bin/openjkdf2-64" -o "$bin/openjkdf2-64.dsym"
    for name in libGameNetworkingSockets.dylib libcrypto.dylib libopenal.1.dylib libz.1.dylib; do
        xcrun clang -arch "$arch" -dynamiclib library.c -o "$bin/$name"
    done
done
# A dependency can already be universal in either input (e.g. OpenSSL).
intel=OpenJKDF2_x86_64.app/Contents/MacOS
arm=OpenJKDF2.app/Contents/MacOS
lipo -create "$arm/libcrypto.dylib" "$intel/libcrypto.dylib" -output both.dylib
cp both.dylib "$intel/libcrypto.dylib"
sh "$combine"
out=OpenJKDF2_universal.app/Contents/MacOS
for file in "$out/openjkdf2-64" "$out"/*.dylib; do
    lipo -verify_arch arm64 x86_64 "$file"
done
rm "$intel/libopenal.1.dylib"
if sh "$combine"; then
    echo 'Combined bundle despite missing Intel OpenAL' >&2
    exit 1
fi
