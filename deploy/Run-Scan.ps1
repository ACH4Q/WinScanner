$ErrorActionPreference = 'Stop'
$outDir = 'C:\ProgramData\WinScanner\reports'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = Join-Path $outDir ("{0}-{1:yyyyMMdd-HHmmss}.json" -f $env:COMPUTERNAME, (Get-Date))
$exe = Join-Path $PSScriptRoot 'WinScanner.exe'
& $exe -o $out --offline --quiet
exit $LASTEXITCODE
