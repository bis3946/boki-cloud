# ==============================================================================
# Boki Cloud — One-Command Windows 10/11 Installer (PowerShell)
# Mounts a 1.0 PB Zero-Knowledge Encrypted Virtual SSD (B:\) in Windows Explorer
# Usage (PowerShell):
#   irm https://raw.githubusercontent.com/bis3946/boki-cloud/main/install/windows.ps1 | iex
# ==============================================================================
$ErrorActionPreference = "Stop"

$RepoUrl = if ($env:BOKI_REPO_URL) { $env:BOKI_REPO_URL } else { "https://github.com/bis3946/boki-cloud.git" }
$BaseDir = Join-Path $env:LOCALAPPDATA "BokiCloud"
$AppDir  = Join-Path $BaseDir "app"
$VaultDir = Join-Path $BaseDir "vault"

Write-Host "==> [1/6] Checking Windows dependencies (Git, Python 3, WinFsp, Rclone) via winget..." -ForegroundColor Cyan
function Ensure-WingetPkg($CmdCheck, $PkgId, $DisplayName) {
    if (-not (Get-Command $CmdCheck -ErrorAction SilentlyContinue)) {
        Write-Host "Installing $DisplayName ($PkgId)..." -ForegroundColor Yellow
        winget install --id $PkgId -e --accept-package-agreements --accept-source-agreements
    }
}

Ensure-WingetPkg "git" "Git.Git" "Git"
Ensure-WingetPkg "python" "Python.Python.3.12" "Python 3.12"
Ensure-WingetPkg "rclone" "Rclone.Rclone" "Rclone"

$WinFspDir = "${env:ProgramFiles(x86)}\WinFsp"
if (-not (Test-Path $WinFspDir) -and -not (Test-Path "$env:ProgramFiles\WinFsp")) {
    Write-Host "Installing WinFsp (Windows Virtual SSD Driver)..." -ForegroundColor Yellow
    winget install --id WinFsp.WinFsp -e --accept-package-agreements --accept-source-agreements
}

# Refresh current session PATH after winget installs
$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

Write-Host "==> [2/6] Hardening Sovereign Vault directory ACLs ($VaultDir)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $VaultDir | Out-Null
icacls $VaultDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null

Write-Host "==> [3/6] Fetching Boki Cloud repository & verifying SHA256SUMS..." -ForegroundColor Cyan
if (Test-Path (Join-Path $AppDir ".git")) {
    git -C $AppDir pull --ff-only
} else {
    New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null
    git clone $RepoUrl $AppDir
}

$SumsFile = Join-Path $AppDir "SHA256SUMS"
if (Test-Path $SumsFile) {
    foreach ($line in Get-Content $SumsFile) {
        if ($line -match '^([0-9a-fA-F]{64})\s+(.+)$') {
            $expected = $matches[1].ToLower()
            $relPath = $matches[2].Trim()
            $fullPath = Join-Path $AppDir $relPath
            if (Test-Path $fullPath) {
                $actual = (Get-FileHash -Path $fullPath -Algorithm SHA256).Hash.ToLower()
                if ($actual -ne $expected) {
                    throw "SHA-256 verification FAILED for $relPath (expected $expected, got $actual)"
                }
            }
        }
    }
    Write-Host "Verified repository SHA256SUMS integrity!" -ForegroundColor Green
}

Write-Host "==> [4/6] Creating isolated Python virtual environment & installing crypto packages..." -ForegroundColor Cyan
$VenvPy = Join-Path $AppDir ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    python -m venv (Join-Path $AppDir ".venv")
}
& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -r (Join-Path $AppDir "requirements.txt")

# Add AppDir to User PATH so `boki-cloud` works from any terminal
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$AppDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$AppDir", "User")
    $env:Path += ";$AppDir"
}

Write-Host "==> [5/6] Initializing Sovereign Keys & Rclone Crypt Config..." -ForegroundColor Cyan
$BokiCmd = Join-Path $AppDir "boki-cloud.cmd"
& $BokiCmd init

Write-Host "==> [6/6] Registering Windows Startup Background Launcher & Mounting Virtual SSD..." -ForegroundColor Cyan
$StartupDir = [Environment]::GetFolderPath("Startup")
$VbsPath = Join-Path $StartupDir "BokiCloud-SSD.vbs"
$VbsContent = @"
Set WshShell = CreateObject("WScript.Shell")
WshShell.Run """$VenvPy"" ""$AppDir\boki_cloud_cli.py"" serve", 0, False
WScript.Sleep 2500
WshShell.Run """$VenvPy"" ""$AppDir\boki_cloud_cli.py"" mount-fg", 0, False
WScript.Sleep 4000
WshShell.Run """$VenvPy"" ""$AppDir\boki_cloud_cli.py"" seed-kb", 0, False
"@
Set-Content -Path $VbsPath -Value $VbsContent -Encoding ASCII

# Start immediately in current session
wscript.exe $VbsPath
Start-Sleep -Seconds 6

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  Boki Cloud Sovereign Virtual SSD (1.0 PB) Installed on Windows!" -ForegroundColor Green
Write-Host "  Open 'This PC' in Windows Explorer to view your 'Boki Cloud' SSD!"
Write-Host "----------------------------------------------------------------------"
Write-Host "  NEXT STEP (New Vault):"
Write-Host "    boki-cloud auth-qr"
Write-Host "    boki-cloud escrow-keys"
Write-Host ""
Write-Host "  OR JOIN YOUR EXISTING VAULT FROM LINUX/ANDROID:"
Write-Host "    boki-cloud join C:\path\to\boki-cloud-recovery-kit.enc"
Write-Host "======================================================================" -ForegroundColor Green
