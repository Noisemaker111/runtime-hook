#!/usr/bin/env bash
# Builds the Linux library, controller, example and test target into build/.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
blood build library --emit cdylib -o build/libruntime_hook.so
blood build runtime_hook_cli.main -o build/runtime-hook
blood build detour_example --emit cdylib -o build/libdetour_example.so
clang -O2 -g -Wall -Wextra -Werror tests/target.c -o build/target -pthread -lm
