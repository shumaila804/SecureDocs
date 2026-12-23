@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title SecureDocs launcher

rem ---- find a working Python (the Microsoft Store "python" shortcut does not count)
set "PY="
py -3 --version >nul 2>nul && set "PY=py -3"
if not defined PY ( python --version >nul 2>nul && set "PY=python" )
if not defined PY (
  echo.
  echo  Python is not installed yet.
  echo  1. Download it from https://www.python.org/downloads/
  echo  2. In the installer, TICK "Add python.exe to PATH"
  echo  3. Run this file again.
  start https://www.python.org/downloads/
  pause
  exit /b 1
)

rem ---- one-time setup
if not exist venv\Scripts\python.exe (
  echo Creating virtual environment...
  %PY% -m venv venv || ( echo Could not create venv & pause & exit /b 1 )
)
if not exist venv\.deps_ok (
  echo Installing requirements, please wait...
  venv\Scripts\python.exe -m pip install --quiet --upgrade pip
  venv\Scripts\python.exe -m pip install --quiet -r requirements.txt || ( echo Install failed - check your internet & pause & exit /b 1 )
  echo ok> venv\.deps_ok
)
set "VPY=%~dp0venv\Scripts\python.exe"

:menu
cls
echo ==============================================
echo   SecureDocs - Secure Document Management
echo ==============================================
echo   1  Start HARDENED build    (https://127.0.0.1:5443)
echo   2  Start VULNERABLE build  (http://127.0.0.1:5001)
echo   3  Show current MFA code for a hardened-build user
echo   4  Show authenticator QR code for a user (scan with phone)
echo   5  Run all tests (before/after evidence)
echo   6  Reset hardened build (delete data, create fresh demo data)
echo   7  Exit
echo ==============================================
choice /c 1234567 /n /m "Choose 1-7: "
if errorlevel 7 exit /b 0
if errorlevel 6 goto reset
if errorlevel 5 goto tests
if errorlevel 4 goto qr
if errorlevel 3 goto code
if errorlevel 2 goto vuln
if errorlevel 1 goto secure

:secure
if not exist secure\instance\securedocs.db (
  echo.
  echo First run: creating demo accounts. WRITE DOWN or screenshot the passwords below.
  echo Tip: use option 3 later to get login codes, no phone needed.
  echo.
  "%VPY%" run_secure.py seed
  echo.
  pause
)
start "SecureDocs - hardened" cmd /k ""%VPY%" run_secure.py"
timeout /t 3 >nul
start https://127.0.0.1:5443
echo.
echo Browser warning about the certificate is expected (self-signed lab certificate): Advanced - Continue.
pause
goto menu

:vuln
start "SecureDocs - VULNERABLE" cmd /k ""%VPY%" run_vulnerable.py"
timeout /t 3 >nul
start http://127.0.0.1:5001
pause
goto menu

:code
set /p U="Username (admin, manager, alice, bob, auditor): "
echo.
echo Current 6-digit code for %U%:
"%VPY%" run_secure.py code %U%
echo (valid for about 30 seconds)
pause
goto menu

:qr
set /p U="Username (admin, manager, alice, bob, auditor): "
"%VPY%" run_secure.py qr %U%
pause
goto menu

:tests
"%VPY%" -W ignore -m unittest -v tests.test_securedocs
pause
goto menu

:reset
choice /c YN /m "Delete all hardened-build data and start fresh?"
if errorlevel 2 goto menu
rmdir /s /q secure\instance
"%VPY%" run_secure.py seed
pause
goto menu
