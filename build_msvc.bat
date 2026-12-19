@echo off
REM Build fic.exe and fic-gui.exe with the Microsoft C compiler (cl).
REM Usage:  build_msvc.bat          optimised build
REM         build_msvc.bat debug    debug build (for the VS Code debugger)
REM Works from any terminal: if cl.exe is not on PATH it is located through vswhere.
setlocal
cd /d "%~dp0"

set "OPT=/O2"
if /i "%~1"=="debug" set "OPT=/Zi /Od /Fdbuild\"

where cl >nul 2>nul
if not errorlevel 1 goto :have_cl

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :no_vs
set "VSPATH="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH goto :no_vs
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 goto :no_vs

:have_cl
if not exist build mkdir build

echo Building build\fic.exe ...
cl /nologo /W3 %OPT% /D_CRT_SECURE_NO_WARNINGS /Isrc src\main.c src\fic.c src\sha256.c src\platform.c /Fobuild\ /Fe:build\fic.exe
if errorlevel 1 goto :fail

echo Building build\fic-gui.exe ...
cl /nologo /O2 /D_CRT_SECURE_NO_WARNINGS tools\embed.c /Fobuild\ /Fe:build\embed.exe
if errorlevel 1 goto :fail
build\embed.exe index_html < web\index.html > build\index_html.h
if errorlevel 1 goto :fail
cl /nologo /W3 %OPT% /D_CRT_SECURE_NO_WARNINGS /Isrc /Ibuild src\gui_server.c src\fic.c src\sha256.c src\platform.c /Fobuild\ /Fe:build\fic-gui.exe ws2_32.lib
if errorlevel 1 goto :fail

echo.
echo Done: build\fic.exe  build\fic-gui.exe
exit /b 0

:no_vs
echo ERROR: Visual Studio C++ compiler not found.
echo Install "Visual Studio Build Tools" and tick "Desktop development with C++",
echo or use WSL (see README).
exit /b 1

:fail
echo BUILD FAILED
exit /b 1
