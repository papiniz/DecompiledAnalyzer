@echo off
setlocal
set "APP_EXE=%~dp0DecompiledAnalyser.exe"

if not exist "%APP_EXE%" (
    echo [ERROR] DecompiledAnalyser.exe not found next to this script: "%APP_EXE%"
    exit /b 1
)

for %%E in (.exe .dll .sys) do (
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser" /ve /d "Inspect PE with DecompiledAnalyser" /f >nul
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser" /v "Icon" /d "%APP_EXE%" /f >nul
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser\command" /ve /d "\"%APP_EXE%\" --pause-on-exit \"%%1\"" /f >nul
)

for %%E in (.c .cpp) do (
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser" /ve /d "Analyze Decompiled C with DecompiledAnalyser" /f >nul
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser" /v "Icon" /d "%APP_EXE%" /f >nul
    reg add "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser\command" /ve /d "\"%APP_EXE%\" --pause-on-exit -i \"%%1\"" /f >nul
)

echo [OK] Registered Explorer context menu entries for %APP_EXE% under HKCU (no admin required).
exit /b 0
