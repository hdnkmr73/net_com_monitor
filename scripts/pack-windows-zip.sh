#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
DEST_NAME="net-com-monitor-windows"
OUT="${1:-$ROOT/dist/net-com-monitor-windows.zip}"

cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$STAGE/$DEST_NAME"
# ソースと文書。bin/obj/.git と中間生成物は入れない。
tar -C "$ROOT" \
  --exclude='./.git' \
  --exclude='./bin' \
  --exclude='./obj' \
  --exclude='./dist' \
  --exclude='./**/bin' \
  --exclude='./**/obj' \
  --exclude='./TestResults' \
  -cf - . | tar -C "$STAGE/$DEST_NAME" -xf -

mkdir -p "$STAGE/$DEST_NAME/dist"
if [[ -f "$ROOT/dist/NetComMonitor-Setup-1.0.0.exe" ]]; then
  cp "$ROOT/dist/NetComMonitor-Setup-1.0.0.exe" "$STAGE/$DEST_NAME/dist/"
fi
# 自己完結の展開物はインストーラーに含まれる。zip を扱いやすい大きさに保つため、展開済み payload は入れない。

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
( cd "$STAGE" && zip -r -q "$OUT" "$DEST_NAME" )
echo "$OUT"
