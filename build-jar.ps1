$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
& (Join-Path $root 'build.ps1')
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if (-not (Get-Command jar -ErrorAction SilentlyContinue)) {
    Write-Error 'jar tool was not found on PATH. Install JDK 17 or newer.'
    exit 1
}

$outDir = Join-Path $root 'out'
$distDir = Join-Path $root 'dist'
$stageDir = Join-Path $distDir 'stage'

if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
}
if (Test-Path $stageDir) {
    Remove-Item -Path $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

$clientJar = Join-Path $distDir 'e2ee-chat.jar'
$serverJar = Join-Path $distDir 'e2ee-server.jar'

try {
    Copy-Item -Path (Join-Path $outDir '*') -Destination $stageDir -Recurse -Force
    $testStage = Join-Path $stageDir 'com\e2ee\test'
    if (Test-Path $testStage) {
        Remove-Item -Path $testStage -Recurse -Force
    }

    & jar --create --file $clientJar --main-class com.e2ee.client.ui.ClientApp -C $stageDir .
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    & jar --create --file $serverJar --main-class com.e2ee.server.ChatServer -C $stageDir .
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    if (Test-Path $stageDir) {
        Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Packaged runnable JARs:"
Write-Host "  Client: $clientJar"
Write-Host "  Server: $serverJar"
