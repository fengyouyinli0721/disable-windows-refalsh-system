@echo off
setlocal
set "WUB_SCRIPT=%~dp0win_update_blocker.ps1"

if not exist "%WUB_SCRIPT%" (
    echo [Error] Cannot find win_update_blocker.ps1 in the same folder.
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; Start-Process -FilePath 'powershell.exe' -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + $q + $env:WUB_SCRIPT + $q) -Verb RunAs"
    exit /b
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%WUB_SCRIPT%"
endlocal
