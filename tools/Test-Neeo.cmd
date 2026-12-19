@echo off
setlocal
title Neeo VPN - Windows diagnostics
pushd "%~dp0" || exit /b 1
echo Checking the installed Neeo client. Allow up to 75 seconds.
echo No settings will be changed. No report will be uploaded.
echo VPN checks use Google and, if needed, Microsoft via the active VPN.
echo AntiDPI checks use TCP and HTTP/3 on the first marked domain of each enabled service.
echo If marked for testing, the Discord CDN is checked with a public avatar.
echo YouTube checks may fetch a thumbnail and 64 KiB from a public test video.
echo A missing stream link is unconfirmed. Images do not prove video playback.
echo If needed, a temporary muted YouTube player will open for up to 25 seconds.
echo Keep AntiDPI on until the test ends. Close the player to skip playback.
echo Saved TLS failures and deferred automatic tests are summarized below.
echo Active checks and comparisons are reported separately.
echo An HTTP/3 handshake timeout with working HTTPS is marked unconfirmed.
echo You can run this during automatic selection. Saved results are a snapshot.
echo.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $p=(Get-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\NeeoVPN' -ErrorAction SilentlyContinue).InstallLocation; if(-not $p){$p=Join-Path $env:ProgramFiles 'NeeoVPN'}; $tool=Join-Path $p 'neeo-probe-0.exe'; if(!(Test-Path -LiteralPath $tool -PathType Leaf)){Write-Host 'Diagnostic helper not found. Install the matching Windows test build first.';exit 2}; if((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash -ne '@PROBE_SHA256@'){Write-Host 'Helper checksum mismatch. Use the installer supplied with this script.';exit 3}; & $tool '--diagnose';exit $LASTEXITCODE"
if errorlevel 1 echo The test could not finish. Please note the error above.
popd
pause
endlocal
