$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
$srcDir = Join-Path $root 'src'
$outDir = Join-Path $root 'out'

if (-not (Get-Command javac -ErrorAction SilentlyContinue)) {
    Write-Error 'javac was not found on PATH. Install JDK 17 or newer.'
    exit 1
}

$javaFiles = Get-ChildItem -Path $srcDir -Filter '*.java' -Recurse | ForEach-Object { $_.FullName }
if (-not $javaFiles -or $javaFiles.Count -eq 0) {
    Write-Error "No Java source files found under $srcDir."
    exit 1
}

if (Test-Path $outDir) {
    Remove-Item -Path $outDir -Recurse -Force
}
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

# Use an argfile so long classpaths or large file counts never exceed Windows command-line limits.
$argFile = Join-Path $outDir 'sources.txt'
$quotedFiles = $javaFiles | ForEach-Object { '"' + ($_ -replace '\\', '/') + '"' }
Set-Content -Path $argFile -Value $quotedFiles -Encoding ASCII

try {
    & javac --release 17 -encoding UTF-8 -Xlint:all -d $outDir "@$argFile"
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Remove-Item -Path $argFile -ErrorAction SilentlyContinue
}

Write-Host "Build succeeded ($($javaFiles.Count) source file(s) -> $outDir)."
