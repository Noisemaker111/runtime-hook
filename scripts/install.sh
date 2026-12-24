#!/usr/bin/env bash
# Puts the controller in ~/.local/bin and the hook library beside it in ~/.local/lib, where the
# controller looks for it. PREFIX overrides ~/.local.
set -euo pipefail
cd "$(dirname "$0")/.."
PREFIX=${PREFIX:-$HOME/.local}
scripts/build.sh
# `install` replaces the file rather than rewriting it, so a process that already loaded the
# old library keeps running on the old one.
install -D -m 755 build/runtime-hook "$PREFIX/bin/runtime-hook"
install -D -m 755 build/libruntime_hook.so "$PREFIX/lib/runtime-hook/libruntime_hook.so"
echo "installed $PREFIX/bin/runtime-hook"
