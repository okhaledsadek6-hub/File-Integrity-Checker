@echo off
REM Demo: record a sample folder, change it, verify it.
cd /d "%~dp0.."
if exist demo rmdir /s /q demo
if exist demo.manifest del demo.manifest
mkdir demo\sub
echo hello> demo\a.txt
echo notes> demo\b.txt
echo nested> demo\sub\c.txt
echo === 1. Record the folder ===
build\fic.exe init demo -m demo.manifest
echo.
echo === 2. Verify: nothing changed yet ===
build\fic.exe verify demo -m demo.manifest
echo.
echo === 3. Modify a.txt, delete b.txt, add d.txt ===
echo HACKED> demo\a.txt
del demo\b.txt
echo new> demo\d.txt
echo.
echo === 4. Verify again ===
build\fic.exe verify demo -m demo.manifest
exit /b 0
