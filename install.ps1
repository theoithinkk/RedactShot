<#
Installs RedactShot for the current user and makes it the screenshot tool:
creates .venv, installs requirements, adds a Startup shortcut and starts it now.
No admin rights needed. Run it again after pulling changes; it restarts RedactShot.

  powershell -ExecutionPolicy Bypass -File .\install.ps1                      install or update
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -KeepOsShortcuts     only Ctrl+Shift+S
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall           stop and remove
#>
param([switch]$Uninstall, [switch]$KeepOsShortcuts)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$link = Join-Path ([Environment]::GetFolderPath('Startup')) 'RedactShot.lnk'
$pythonw = Join-Path $root '.venv\Scripts\pythonw.exe'

# Stop a running copy first; it holds Ctrl+Shift+S, so a second one would refuse to start.
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
    Where-Object CommandLine -like '*redactshot.py*' |
    Invoke-CimMethod -MethodName Terminate | Out-Null

if ($Uninstall) {
    Remove-Item $link -ErrorAction SilentlyContinue
    Write-Host 'RedactShot stopped and removed from Startup. Win+Shift+S and PrintScreen are back to Windows.'
    Write-Host "Your settings and terms list are still in $env:APPDATA\RedactShot."
    return
}

if (-not (Test-Path $pythonw)) {
    Write-Host 'Creating .venv...'
    if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -m venv (Join-Path $root '.venv') }
    elseif (Get-Command python -ErrorAction SilentlyContinue) { & python -m venv (Join-Path $root '.venv') }
    else { throw 'Python 3.10 or newer is needed: https://www.python.org/downloads/' }
    if ($LASTEXITCODE) { throw 'Could not create the virtual environment.' }
}
Write-Host 'Installing requirements...'
& (Join-Path $root '.venv\Scripts\python.exe') -m pip install --quiet --disable-pip-version-check -r (Join-Path $root 'requirements.txt')
if ($LASTEXITCODE) { throw 'pip install failed.' }

$arguments = "`"$(Join-Path $root 'redactshot.py')`""
if ($KeepOsShortcuts) { $arguments += ' --keep-os-shortcuts' }
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
$shortcut.TargetPath = $pythonw
$shortcut.Arguments = $arguments
$shortcut.WorkingDirectory = $root
$shortcut.Description = 'RedactShot screenshot redaction'
$shortcut.Save()

Start-Process -FilePath $pythonw -ArgumentList $arguments -WorkingDirectory $root
$keys = if ($KeepOsShortcuts) { 'Ctrl+Shift+S' } else { 'Ctrl+Shift+S, Win+Shift+S and PrintScreen' }
Write-Host "RedactShot is running and starts at every login. $keys now open it."
Write-Host "Add your account ID, root email and account name to $env:APPDATA\RedactShot\terms.txt"
