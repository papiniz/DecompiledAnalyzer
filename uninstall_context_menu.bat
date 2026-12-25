@echo off
setlocal
for %%E in (.exe .dll .sys .c .cpp) do (
    reg delete "HKCU\Software\Classes\SystemFileAssociations\%%E\shell\DecompiledAnalyser" /f >nul 2>&1
)
echo [OK] Removed DecompiledAnalyser Explorer context menu entries.
exit /b 0
