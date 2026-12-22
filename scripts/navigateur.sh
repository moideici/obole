#!/bin/sh
# Lance la démo, puis les scénarios de vol dans un vrai Chromium.
# OBOLE_CHROME : chemin du navigateur ; sinon, le dernier Chromium de Playwright.
set -e
cd "$(dirname "$0")/.."
if [ -z "$OBOLE_CHROME" ] && [ -n "$LOCALAPPDATA" ]; then
  C=$(ls -d "$(cygpath "$LOCALAPPDATA")"/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell.exe 2>/dev/null | tail -1)
  [ -n "$C" ] && OBOLE_CHROME=$(cygpath -w "$C") && export OBOLE_CHROME
fi
npm --prefix client run --silent build -- --log-level=error
cargo build -q --release --example demo
./target/release/examples/demo & D=$!
trap 'kill $D' EXIT
sleep 1
npm --prefix client run --silent test:vol
