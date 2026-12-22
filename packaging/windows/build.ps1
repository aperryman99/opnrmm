# Builds the MSI installers into out\ from the binaries in dist\.
# Usage: packaging\windows\build.ps1 -Version v0.1.0
# Needs WiX 5: dotnet tool install --global wix --version 5.0.2
param([Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '..\..')
$name = $Version.TrimStart('v')
$msiVersion = $name -replace '-.*$', '' # MSI versions are numeric only
New-Item -ItemType Directory -Force out | Out-Null
wix extension add --global WixToolset.UI.wixext/5.0.2
wix extension add --global WixToolset.Util.wixext/5.0.2

function Build-Msi($app, $arch, $goArch) {
  wix build "packaging\windows\$app.wxs" -arch $arch -ext WixToolset.UI.wixext -ext WixToolset.Util.wixext `
    -d "Version=$msiVersion" -d "GoArch=$goArch" -d "Dist=$PWD\dist" -pdbtype none -o "out\opnrmm-$app-$name-windows-$arch.msi"
}
Build-Msi server x64 amd64
Build-Msi agent x64 amd64
Build-Msi agent arm64 arm64
