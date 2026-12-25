#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="${HOME}/.dotnet:${PATH}"
DIST="$ROOT/dist"
PAYLOAD="$DIST/payload"
rm -rf "$PAYLOAD" "$DIST/NetComMonitor-Setup-1.0.0.exe"
mkdir -p "$PAYLOAD/app" "$PAYLOAD/collector"

dotnet publish "$ROOT/src/NetComMonitor.App/NetComMonitor.App.csproj" \
  -c Release -r win-x64 --self-contained true \
  -p:EnableWindowsTargeting=true \
  -o "$PAYLOAD/app"

dotnet publish "$ROOT/src/NetComMonitor.Collector/NetComMonitor.Collector.csproj" \
  -c Release -r win-x64 --self-contained true \
  -p:EnableWindowsTargeting=true \
  -o "$PAYLOAD/collector"

makensis "$ROOT/installer/NetComMonitor.nsi"
echo "Installer: $DIST/NetComMonitor-Setup-1.0.0.exe"
ls -lh "$DIST/NetComMonitor-Setup-1.0.0.exe"
