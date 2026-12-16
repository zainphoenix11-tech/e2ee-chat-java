param(
    [int]$Port = 9090
)

$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
& (Join-Path $root 'build.ps1')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$outDir = Join-Path $root 'out'
$serverClass = Join-Path $outDir 'com\e2ee\server\ChatServer.class'
if (-not (Test-Path $serverClass)) {
    Write-Error 'com.e2ee.server.ChatServer is not implemented yet (scheduled for Phase J1).'
    exit 1
}

& java -cp $outDir com.e2ee.server.ChatServer $Port
exit $LASTEXITCODE
