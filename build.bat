:: X-Core build script (MSVC). The version lives in ..\VERSION and is projected
:: into <engine_src>\version.h by core\scripts\sync_version.py; never write a
:: version literal into a source file or the --json output will drift from the
:: banner again. Every path below is resolved from xcore.json (docs/layout.md):
:: renaming a root does not require touching this script.
@echo off
setlocal
cd /d "%~dp0"
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

echo [0/3] Syncing version from VERSION...
python "%~dp0core\scripts\sync_version.py"
if %errorlevel% neq 0 goto fail

for /f "usebackq delims=" %%p in (`python "%~dp0core\scripts\resolve_path.py" engine_src`) do set "ENGINE_SRC=%%p"
for /f "usebackq delims=" %%p in (`python "%~dp0core\scripts\resolve_path.py" engine`) do set "ENGINE=%%p"
for /f "usebackq delims=" %%p in (`python "%~dp0core\scripts\resolve_path.py" cache obj`) do set "OBJDIR=%%p"
if not defined ENGINE_SRC goto fail
if not defined ENGINE goto fail
if not defined OBJDIR goto fail

set CFLAGS=/std:c++17 /EHsc /O2 /I "%ENGINE_SRC%" /DXCORE_NO_MAIN
set SQLITE_FLAGS=/DSQLITE_OMIT_DEPRECATED /DSQLITE_THREADSAFE=1 /DSQLITE_OMIT_LOAD_EXTENSION /DSQLITE_OMIT_JSON

if not exist "%OBJDIR%" mkdir "%OBJDIR%"
if not exist "%ENGINE_SRC%" goto fail

echo [1/3] Building %ENGINE% (deterministic, no network)...
cl %CFLAGS% %SQLITE_FLAGS% /Fo"%OBJDIR%/" /Fe"%ENGINE%" "%ENGINE_SRC%/main.cpp" "%ENGINE_SRC%/xcore.cpp" "%ENGINE_SRC%/case_db.cpp" "%ENGINE_SRC%/sqlite3.c" /link bcrypt.lib
if %errorlevel% neq 0 goto fail

echo [2/3] Writing the machine contract from --manifest...
python "%~dp0core\scripts\gen_engine_contract.py"
if %errorlevel% neq 0 goto fail

echo [3/3] Contract check...
python "%~dp0core\scripts\gen_engine_contract.py" --check
if %errorlevel% neq 0 goto fail

:ok
echo.
echo [OK] Engine built: %ENGINE% (+ contracts\engine-cli.json)
goto end

:fail
echo [FAIL] Build failed.
:end
endlocal
