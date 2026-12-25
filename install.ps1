<#
Installs RedactShot for the current user and makes it the screenshot tool:
builds it, copies the program to %LOCALAPPDATA%\Programs\RedactShot, adds a Startup shortcut and starts it now.
No admin rights needed. Run it again after pulling changes; it restarts RedactShot.
If a ready-made redactshot.exe is next to this script, it installs that one and builds nothing.

  powershell -ExecutionPolicy Bypass -File .\install.ps1                      install or update
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -KeepOsShortcuts     only Ctrl+Shift+S
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall           stop and remove
#>
param([switch]$Uninstall, [switch]$KeepOsShortcuts)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$link = Join-Path ([Environment]::GetFolderPath('Startup')) 'RedactShot.lnk'
$folder = Join-Path $env:LOCALAPPDATA 'Programs\RedactShot'
$exe = Join-Path $folder 'redactshot.exe'

function Stop-RedactShot {
    # A running copy holds Ctrl+Shift+S, so a second one would refuse to start. The first line is the
    # earlier Python version.
    $running = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object CommandLine -like '*redactshot.py*') +
        @(Get-CimInstance Win32_Process -Filter "Name='redactshot.exe'")
    foreach ($process in $running) {
        Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $process.ProcessId -Timeout 10 -ErrorAction SilentlyContinue
    }
}

if ($Uninstall) {
    Stop-RedactShot
    Remove-Item $link, $exe, $folder -ErrorAction SilentlyContinue
    Write-Host 'RedactShot stopped and removed. Win+Shift+S and PrintScreen are back to Windows.'
    Write-Host "Your settings and terms list are still in $env:APPDATA\RedactShot."
    return
}

$built = Join-Path $root 'redactshot.exe'
if (-not (Test-Path $built)) {
    $cargo = (Get-Command cargo -ErrorAction SilentlyContinue).Source
    if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    if (-not (Test-Path $cargo)) { throw 'Rust is needed to build RedactShot: https://rustup.rs' }
    # The QR decoder is C++. Visual Studio brings a CMake that knows its own compiler version.
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        $cmake = "$vs\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin"
        if (Test-Path $cmake) { $env:PATH = "$cmake;$env:PATH" }
    }
    if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
        throw 'The Visual Studio Build Tools are needed, with "Desktop development with C++": https://aka.ms/buildtools'
    }
    Write-Host 'Building (a few minutes the first time)...'
    # From the repo folder, so cargo also reads its .cargo\config.toml. Stopping comes after the build, so a
    # failed build leaves the running copy alone.
    Push-Location $root
    try { & $cargo build --release --locked --quiet } finally { Pop-Location }
    if ($LASTEXITCODE) { throw 'The build failed.' }
    $built = Join-Path $root 'target\release\redactshot.exe'
}

Stop-RedactShot
New-Item -ItemType Directory -Force $folder | Out-Null
Copy-Item $built $exe -Force

$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
$shortcut.TargetPath = $exe
$shortcut.Arguments = if ($KeepOsShortcuts) { '--keep-os-shortcuts' } else { '' }
$shortcut.WorkingDirectory = $folder
$shortcut.Description = 'RedactShot screenshot redaction'
$shortcut.Save()

Start-Process $link
$keys = if ($KeepOsShortcuts) { 'Ctrl+Shift+S' } else { 'Ctrl+Shift+S, Win+Shift+S and PrintScreen' }
Write-Host "RedactShot is running and starts at every login. $keys now open it."
Write-Host "Add your account ID, root email and account name to $env:APPDATA\RedactShot\terms.txt"
