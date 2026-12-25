#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
MAIN_OUT="$ROOT/build/classes/main"
TEST_OUT="$ROOT/build/classes/test"
mkdir -p "$MAIN_OUT" "$TEST_OUT"

mapfile -t MAIN_FILES < <(find "$ROOT/src/main/java" -name '*.java')
mapfile -t TEST_FILES < <(find "$ROOT/src/test/java" -name '*.java')

javac --release 17 -encoding UTF-8 -d "$MAIN_OUT" "${MAIN_FILES[@]}"
javac --release 17 -encoding UTF-8 -cp "$MAIN_OUT" -d "$TEST_OUT" "${TEST_FILES[@]}"
java -cp "$MAIN_OUT:$TEST_OUT" dev.pratwhou.loglens.LogLensTest
jar cfe "$ROOT/build/loglens.jar" dev.pratwhou.loglens.Main -C "$MAIN_OUT" .
echo "Built build/loglens.jar successfully."
