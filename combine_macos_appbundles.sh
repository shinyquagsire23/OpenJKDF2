#!/bin/sh
set -e

arm=OpenJKDF2.app/Contents/MacOS
intel=OpenJKDF2_x86_64.app/Contents/MacOS
bundle=OpenJKDF2_universal.app
out=$bundle/Contents/MacOS

rm -rf "$bundle"
cp -R OpenJKDF2.app "$bundle"
mv "$out/openjkdf2-64.dsym" "$out/openjkdf2-64_arm64.dsym"
cp -R "$intel/openjkdf2-64.dsym" "$out/openjkdf2-64_x86_64.dsym"

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

select_slice() {
    if [ "$(lipo -archs "$1")" = "$2" ]; then
        printf '%s\n' "$1"
    else
        lipo "$1" -thin "$2" -output "$scratch/$2" || return 1
        printf '%s\n' "$scratch/$2"
    fi
}

combine() {
    name=$1
    arm_file=$(select_slice "$arm/$name" arm64)
    intel_file=$(select_slice "$intel/$name" x86_64)
    lipo -create "$arm_file" "$intel_file" -output "$out/$name"
    lipo "$out/$name" -verify_arch arm64 x86_64
}

combine openjkdf2-64
# Both builds must supply the same libraries. Reject a missing slice before
# signing a bundle which would only launch on one architecture.
for name in libz.1.dylib libGameNetworkingSockets.dylib libcrypto.dylib libopenal.1.dylib; do
    if [ ! -f "$arm/$name" ] || [ ! -f "$intel/$name" ]; then
        echo "Missing required input for $name" >&2
        exit 1
    fi
done
for library in "$intel"/*.dylib; do
    test -f "$arm/${library##*/}" || { echo "Missing arm64 input: $library" >&2; exit 1; }
done
for library in "$arm"/*.dylib; do
    combine "${library##*/}"
done

chmod 774 "$out/openjkdf2-64" "$out"/*.dylib
codesign -s - "$bundle" --force --deep --verbose
