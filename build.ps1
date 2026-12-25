$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$mainOut = Join-Path $root 'build\classes\main'
$testOut = Join-Path $root 'build\classes\test'
New-Item -ItemType Directory -Force $mainOut, $testOut | Out-Null

$mainFiles = Get-ChildItem (Join-Path $root 'src\main\java') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName }
$testFiles = Get-ChildItem (Join-Path $root 'src\test\java') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName }

javac --release 17 -encoding UTF-8 -d $mainOut $mainFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

javac --release 17 -encoding UTF-8 -cp $mainOut -d $testOut $testFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

java -cp "$mainOut;$testOut" dev.pratwhou.loglens.LogLensTest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

jar cfe (Join-Path $root 'build\loglens.jar') dev.pratwhou.loglens.Main -C $mainOut .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Built build\loglens.jar successfully."
