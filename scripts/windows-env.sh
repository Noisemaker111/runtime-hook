# Sourced: environment for cross-building x86_64-pc-windows-msvc from Linux with an xwin SDK.
XWIN=${XWIN:-$HOME/.cache/cargo-xwin/xwin}
[ -d "$XWIN/crt/lib/x86_64" ] || { echo "no Windows SDK at $XWIN (set XWIN to an xwin splat)" >&2; return 1; }
export INCLUDE="$XWIN/crt/include;$XWIN/sdk/include/ucrt;$XWIN/sdk/include/um;$XWIN/sdk/include/shared"
export LIB="$XWIN/crt/lib/x86_64;$XWIN/sdk/lib/um/x86_64;$XWIN/sdk/lib/ucrt/x86_64"
export BLOOD_CC=${BLOOD_WINDOWS_CC:-$(command -v clang-20 || command -v clang)}
