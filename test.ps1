$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
& (Join-Path $root 'build.ps1')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$outDir = Join-Path $root 'out'
& java -cp $outDir com.e2ee.test.AllTests @args
exit $LASTEXITCODE
