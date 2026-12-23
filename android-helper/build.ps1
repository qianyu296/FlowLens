param([string]$Go = 'go')
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$destination = Join-Path $root 'src-tauri\bin'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
$previousOS = $env:GOOS
$previousArch = $env:GOARCH
$previousCGO = $env:CGO_ENABLED
Push-Location $PSScriptRoot
try {
    $env:GOOS = 'linux'
    $env:CGO_ENABLED = '0'
    foreach ($architecture in @('amd64', 'arm64')) {
        $env:GOARCH = $architecture
        & $Go build -trimpath -ldflags '-s -w' -o (Join-Path $destination "flowlens-android-$architecture") .
        if ($LASTEXITCODE -ne 0) { throw "Android helper build failed ($architecture)" }
    }
    $goRoot = (& $Go env GOROOT).Trim()
    Copy-Item -LiteralPath (Join-Path $goRoot 'LICENSE') -Destination (Join-Path $destination 'flowlens-android-go-license.txt') -Force
} finally {
    $env:GOOS = $previousOS
    $env:GOARCH = $previousArch
    $env:CGO_ENABLED = $previousCGO
    Pop-Location
}
