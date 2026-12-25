$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
$Payload = Join-Path $Dist "payload"
if (Test-Path $Payload) { Remove-Item -Recurse -Force $Payload }
New-Item -ItemType Directory -Force -Path (Join-Path $Payload "app"), (Join-Path $Payload "collector") | Out-Null

dotnet publish (Join-Path $Root "src\NetComMonitor.App\NetComMonitor.App.csproj") -c Release -r win-x64 --self-contained true -o (Join-Path $Payload "app")
dotnet publish (Join-Path $Root "src\NetComMonitor.Collector\NetComMonitor.Collector.csproj") -c Release -r win-x64 --self-contained true -o (Join-Path $Payload "collector")

$makensis = Get-Command makensis -ErrorAction SilentlyContinue
if (-not $makensis) {
  $candidate = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
  if (Test-Path $candidate) { $makensis = $candidate } else { throw "NSIS (makensis) が見つかりません。" }
} else {
  $makensis = $makensis.Source
}
& $makensis (Join-Path $Root "installer\NetComMonitor.nsi")
Write-Host "Installer: $(Join-Path $Dist 'NetComMonitor-Setup-1.0.0.exe')"
