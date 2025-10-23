@echo off
echo ========================================
echo SMBSessionForensics - Compilation
echo ========================================

set SRC=SMBSessionForensics.cpp
set OUT=SMBSessionForensics.exe
set LIBS=comctl32.lib netapi32.lib user32.lib gdi32.lib

echo Compilation avec cl.exe (MSVC)...
cl.exe /nologo /EHsc /W4 /O2 /DUNICODE /D_UNICODE %SRC% /Fe:%OUT% /link %LIBS%

if %errorlevel% neq 0 (
    echo.
    echo Erreur de compilation!
    pause
    exit /b 1
)

echo.
echo Compilation reussie: %OUT%
echo.
echo IMPORTANT: Necessite droits administrateur pour NetSessionEnum/NetFileEnum
echo.
pause
