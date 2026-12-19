# Windows smoke test for File Integrity Checker (PowerShell)
# Run from repository root: powershell -ExecutionPolicy Bypass -File scripts\test_windows.ps1
$ErrorActionPreference = 'Stop'

function Assert($cond, $msg) {
  if (-not $cond) { throw "FAIL: $msg" }
  Write-Host "PASS: $msg"
}

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $root

if (!(Test-Path "build\fic.exe") -or !(Test-Path "build\fic-gui.exe")) {
  Write-Host "Building with MSVC..."
  cmd /c build_msvc.bat
}

$fic = Join-Path $root "build\fic.exe"
Assert (Test-Path $fic) "fic.exe exists"

$tmp = Join-Path $env:TEMP ("fic-smoke-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$dir = Join-Path $tmp "data"
$manifest = Join-Path $tmp "manifest.txt"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

"hello" | Set-Content -Encoding UTF8 (Join-Path $dir "a.txt")
"second" | Set-Content -Encoding UTF8 (Join-Path $dir "b.txt")
"مرحبا" | Set-Content -Encoding UTF8 (Join-Path $dir "مرحبا.txt")

& $fic init $dir -m $manifest --json | Out-File -Encoding UTF8 (Join-Path $tmp "init.json")
Assert ($LASTEXITCODE -eq 0) "init exits 0"
$init = Get-Content -Raw (Join-Path $tmp "init.json") | ConvertFrom-Json
Assert ($init.ok -eq $true) "init JSON ok"
Assert ($init.files -eq 3) "init counted 3 files (including Arabic filename)"

& $fic verify $dir -m $manifest --json | Out-File -Encoding UTF8 (Join-Path $tmp "verify-clean.json")
Assert ($LASTEXITCODE -eq 0) "verify clean exits 0"
$clean = Get-Content -Raw (Join-Path $tmp "verify-clean.json") | ConvertFrom-Json
Assert ($clean.clean -eq $true) "verify clean reports clean"

"changed" | Set-Content -Encoding UTF8 (Join-Path $dir "a.txt")
"new file" | Set-Content -Encoding UTF8 (Join-Path $dir "new.txt")
Remove-Item (Join-Path $dir "b.txt")

& $fic verify $dir -m $manifest --json | Out-File -Encoding UTF8 (Join-Path $tmp "verify-diff.json")
$diffExit = $LASTEXITCODE
Assert ($diffExit -eq 1) "verify detects differences (exit 1)"
$diff = Get-Content -Raw (Join-Path $tmp "verify-diff.json") | ConvertFrom-Json
Assert ($diff.modified.Count -ge 1) "modified reported"
Assert ($diff.added.Count -ge 1) "added reported"
Assert ($diff.removed.Count -ge 1) "removed reported"

# Tampered manifest should fail
$tampered = Join-Path $tmp "tampered.txt"
Copy-Item $manifest $tampered
$content = Get-Content -Raw $tampered
$content = $content -replace "([0-9a-f]{64})", "00000000000000000000000000000000$1"
# If replacement is too aggressive, do a safer small edit:
if ($content -eq (Get-Content -Raw $tampered)) { $content = $content.Replace("a.txt", "badtxt") }
Set-Content -Encoding UTF8 -NoNewline $tampered $content
& $fic verify $dir -m $tampered 2>$null
Assert ($LASTEXITCODE -eq 2) "tampered manifest rejected (exit 2)"

Write-Host "All Windows smoke tests passed. Temp dir: $tmp"
