# Installs, upgrades and removes the MSI installers on this (disposable!) machine.
# Usage: packaging\test\windows.ps1 -Version v0.1.0 -UpgradeDir DIR   (elevated)
# UpgradeDir holds the same installers built with a higher version number.
param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$UpgradeDir)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$out = Resolve-Path "$PSScriptRoot\..\..\out"
$check = "$PSScriptRoot/check.sh" -replace '\\', '/'
$bash = 'C:\Program Files\Git\bin\bash.exe'
$data = "$env:ProgramData\OPNRMM\server"

function Msi([string[]]$Arguments) {
  $p = Start-Process msiexec -ArgumentList ($Arguments + '/qn', '/norestart', '/l*v', 'msi.log') -Wait -PassThru
  if ($p.ExitCode -ne 0) { Get-Content msi.log -Tail 150; throw "msiexec $Arguments exited with $($p.ExitCode)" }
}
function Pkg($dir, $app) { (Get-Item "$dir\opnrmm-$app-*-windows-x64.msi").FullName }
function Assert($what, $ok) { if (-not $ok) { throw "check failed: $what" }; Write-Host "ok: $what" }
function ServiceArgs { (Get-CimInstance Win32_Service -Filter "Name='opnrmm-server'").PathName }

Msi '/i', "`"$(Pkg $out server)`""
Assert 'default listen address' ((ServiceArgs) -like '*run --listen 127.0.0.1:8080*')
foreach ($i in 1..30) { if (Test-Path "$data\initial-admin-password.txt") { break }; Start-Sleep 1 }
$pw = (Get-Content "$data\initial-admin-password.txt" -Raw).Trim()
$acl = (Get-Acl "$data\initial-admin-password.txt").Access.IdentityReference.Value | Sort-Object -Unique
Assert "password file is private ($acl)" (-not ($acl | Where-Object { $_ -notin 'BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM' }))

# Without a server the agent service must install, start and wait.
Msi '/i', "`"$(Pkg $out agent)`""
Assert 'unconfigured agent service runs' ((Get-Service opnrmm-agent).Status -eq 'Running')
Msi '/x', "`"$(Pkg $out agent)`""

$token = & $bash $check token $pw
Msi '/i', "`"$(Pkg $out agent)`"", 'SERVER_URL=http://127.0.0.1:8080', "TOKEN=$token"
Assert 'token is not in the installer log' (-not (Select-String -Path msi.log -SimpleMatch $token -Quiet))
& $bash $check device $pw $Version
Invoke-WebRequest http://127.0.0.1:8080/download/opnrmm-agent-linux-amd64 -OutFile "$env:TEMP\agent"

# Upgrade: flags given on the command line are used, then remembered by the next upgrade.
Msi '/x', "`"$(Pkg $out server)`""
Msi '/i', "`"$(Pkg $out server)`"", 'SERVER_ARGS="--listen 127.0.0.1:8080 --public-url http://rmm.test:8080"'
Msi '/i', "`"$(Pkg $UpgradeDir server)`""
Assert 'upgrade keeps the server flags' ((ServiceArgs) -like '*rmm.test*')
Msi '/i', "`"$(Pkg $UpgradeDir agent)`""
& $bash $check device $pw $Version

Msi '/x', "`"$(Pkg $UpgradeDir agent)`""
Msi '/x', "`"$(Pkg $UpgradeDir server)`""
Assert 'services removed' (-not (Get-Service opnrmm-* -ErrorAction SilentlyContinue))
Assert 'data kept' (Test-Path "$data\opnrmm.db")
