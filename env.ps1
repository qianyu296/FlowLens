$env:CARGO_HOME = Join-Path $PSScriptRoot '.tools\cargo'
$env:RUSTUP_HOME = Join-Path $PSScriptRoot '.tools\rustup'
$env:PATH = "$env:CARGO_HOME\bin;$env:PATH"
$env:LIBRARY_PATH = Join-Path $env:RUSTUP_HOME 'toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\lib\self-contained'
$env:CARGO_BUILD_JOBS = '8'
