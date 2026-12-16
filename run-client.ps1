$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
& (Join-Path $root 'build.ps1')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$outDir = Join-Path $root 'out'
$clientClass = Join-Path $outDir 'com\e2ee\client\ui\ClientApp.class'
if (-not (Test-Path $clientClass)) {
    Write-Error 'com.e2ee.client.ui.ClientApp is not implemented yet (scheduled for Phase J1).'
    exit 1
}

& java -cp $outDir com.e2ee.client.ui.ClientApp @args
exit $LASTEXITCODE
