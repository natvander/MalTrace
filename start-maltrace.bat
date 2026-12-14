@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "checkOnly="
if /i "%~1"=="--check" set "checkOnly=1"
if not "%~1"=="" if not defined checkOnly goto usage
if not "%~2"=="" goto usage

set "pushedDir="
pushd "%~dp0" || goto missingDirectory
set "pushedDir=1"
if not exist "server\server.mjs" goto missingServer
if exist "server\server.mjs\" goto missingServer

rem Search PATH, not the current directory or CMD's other executable extensions.
set "nodeExe="
for /f "delims=" %%I in ('"%SystemRoot%\System32\where.exe" $PATH:node.exe 2^>nul') do if not defined nodeExe set "nodeExe=%%I"
if not defined nodeExe goto missingNode
call :probeNode
if not "%nodeVersion:~0,1%"=="v" goto badNode
set "nodeMajor="
set "nodeMinor="
for /f "tokens=1,2 delims=." %%A in ("%nodeVersion:~1%") do (
    set "nodeMajor=%%A"
    set "nodeMinor=%%B"
)
if not defined nodeMinor goto badNode
if %nodeMajor% LSS 22 goto badNode
if %nodeMajor% EQU 22 if %nodeMinor% LSS 2 goto badNode
echo Node.js %nodeVersion%: "%nodeExe%"

for %%I in ("%~dp0..\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat") do set "repoGhidra=%%~fI"
if not exist "%repoGhidra%" for %%I in ("%~dp0..\..\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat") do set "repoGhidra=%%~fI"
set "profileGhidra="
if defined USERPROFILE set "profileGhidra=%USERPROFILE%\OneDrive\Documents\reverse eng\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat"
set "pathObjdump="
for /f "delims=" %%I in ('"%SystemRoot%\System32\where.exe" $PATH:objdump.exe 2^>nul') do if not defined pathObjdump set "pathObjdump=%%I"
setlocal EnableDelayedExpansion

set "candidate=!MALTRACE_GHIDRA_HEADLESS!"
set "MALTRACE_GHIDRA_HEADLESS="
if defined candidate (
    call :useGhidra
    if not defined MALTRACE_GHIDRA_HEADLESS echo WARNING: Ignoring MALTRACE_GHIDRA_HEADLESS; expected an existing absolute .bat path without CMD special characters.
)
if not defined MALTRACE_GHIDRA_HEADLESS (
    set "candidate=!repoGhidra!"
    call :useGhidra
)
if not defined MALTRACE_GHIDRA_HEADLESS (
    set "candidate=!profileGhidra!"
    call :useGhidra
)
if defined MALTRACE_GHIDRA_HEADLESS (
    echo Ghidra launcher: "!MALTRACE_GHIDRA_HEADLESS!"
    call :configureJava
) else (
    echo Ghidra launcher: not found ^(optional; set MALTRACE_GHIDRA_HEADLESS^)
    echo Full JDK: not checked ^(no Ghidra launcher^)
)

set "candidate=!MALTRACE_OBJDUMP!"
set "MALTRACE_OBJDUMP="
if defined candidate (
    call :useObjdump
    if not defined MALTRACE_OBJDUMP echo WARNING: Ignoring MALTRACE_OBJDUMP; expected an existing absolute .exe path.
)
if not defined MALTRACE_OBJDUMP (
    set "candidate=!pathObjdump!"
    call :useObjdump
)
if not defined MALTRACE_OBJDUMP (
    set "candidate=C:\msys64\ucrt64\bin\objdump.exe"
    call :useObjdump
)
if defined MALTRACE_OBJDUMP (
    echo objdump: "!MALTRACE_OBJDUMP!"
) else (
    echo objdump: not found ^(optional; set MALTRACE_OBJDUMP^)
)

if defined checkOnly (
    echo Check complete. Optional tools were not run; the server was not started.
    set "rc=0"
    goto finish
)

echo Starting MalTrace. Open the local URL printed by the server. Press Ctrl+C to stop.
set "ERRORLEVEL="
"!nodeExe!" server\server.mjs
set "rc=!errorlevel!"
if "!rc!"=="0" goto finish
>&2 echo ERROR: MalTrace server exited with code !rc!. See the Node.js output above.
goto fail

:missingDirectory
>&2 echo ERROR: Could not open the MalTrace folder: "%~dp0"
goto startupError
:missingServer
>&2 echo ERROR: server\server.mjs is missing. Extract the full MalTrace ZIP before starting.
goto startupError
:missingNode
>&2 echo ERROR: node.exe was not found on PATH. Install Node.js 22.2 or newer and reopen CMD.
goto startupError
:badNode
if defined nodeVersion echo Found Node.js %nodeVersion% at "%nodeExe%".
>&2 echo ERROR: MalTrace needs a working Node.js 22.2 or newer on PATH.
:startupError
set "rc=1"
:fail
if not defined checkOnly pause
:finish
if defined pushedDir popd
exit /b %rc%

:usage
>&2 echo Usage: start-maltrace.bat [--check]
exit /b 2

:probeNode
setlocal DisableDelayedExpansion
set "NODE_OPTIONS="
set "NODE_V8_COVERAGE="
set "nodeVersion="
for /f "delims=" %%I in ('""%nodeExe%" --version"') do set "nodeVersion=%%I"
endlocal & set "nodeVersion=%nodeVersion%"
exit /b

:absolutePath
if not "!candidate:~1,2!"==":\" if not "!candidate:~0,2!"=="\\" exit /b 1
rem Inspect the variable as data, not as part of the pipe's command line.
set candidate | >nul "%SystemRoot%\System32\findstr.exe" /r /c:"^candidate=.*[?*\"]"
if not errorlevel 1 exit /b 1
exit /b 0

:useGhidra
call :absolutePath || exit /b
if /i not "!candidate:~-4!"==".bat" exit /b
rem The server passes this path through cmd.exe and rejects CMD metacharacters.
set candidate | "%SystemRoot%\System32\findstr.exe" /r /c:"^candidate=.*[%%!^&|<>()]" >nul
if not errorlevel 1 exit /b
if not exist "!candidate!" exit /b
if exist "!candidate!\" exit /b
set "MALTRACE_GHIDRA_HEADLESS=!candidate!"
exit /b

:useObjdump
call :absolutePath || exit /b
if /i not "!candidate:~-4!"==".exe" exit /b
if not exist "!candidate!" exit /b
if exist "!candidate!\" exit /b
set "MALTRACE_OBJDUMP=!candidate!"
exit /b

:configureJava
set "javaMin="
set "javaMax="
for %%I in ("!MALTRACE_GHIDRA_HEADLESS!") do set "ghidraProps=%%~dpI..\Ghidra\application.properties"
if exist "!ghidraProps!" for /f "usebackq tokens=1,2 delims==" %%A in ("!ghidraProps!") do (
    if "%%A"=="application.java.min" set "javaMin=%%B"
    if "%%A"=="application.java.max" set "javaMax=%%B"
)
if defined javaMin echo Ghidra Java minimum: !javaMin!
if defined javaMax echo Ghidra Java maximum: !javaMax!

set "candidate=!JAVA_HOME!"
set "JAVA_HOME="
if defined candidate (
    call :useJdk
    if not defined JAVA_HOME echo WARNING: Ignoring JAVA_HOME; no matching full JDK found there.
)
if not defined JAVA_HOME call :findJava
if not defined JAVA_HOME (
    echo Full JDK: not detected ^(optional; set JAVA_HOME for Ghidra^)
    exit /b
)
set "PATH=!JAVA_HOME!\bin;!PATH!"
echo Full JDK ^(JAVA_HOME^): "!JAVA_HOME!"
exit /b

:findJava
setlocal DisableDelayedExpansion
for /f "delims=" %%I in ('"%SystemRoot%\System32\where.exe" $PATH:javac.exe 2^>nul') do if not defined JAVA_HOME (
    for %%J in ("%%~dpI..") do set "candidate=%%~fJ"
    call :useJdk
)
if defined ProgramFiles for /d %%I in ("%ProgramFiles%\Java\*" "%ProgramFiles%\Eclipse Adoptium\*" "%ProgramFiles%\Microsoft\jdk-*") do if not defined JAVA_HOME (
    set "candidate=%%I"
    call :useJdk
)
endlocal & set "JAVA_HOME=%JAVA_HOME%"
exit /b

:useJdk
setlocal EnableDelayedExpansion
call :absolutePath || exit /b
if not exist "!candidate!\bin\java.exe" exit /b
if exist "!candidate!\bin\java.exe\" exit /b
if not exist "!candidate!\bin\javac.exe" exit /b
if exist "!candidate!\bin\javac.exe\" exit /b
if not exist "!candidate!\release" exit /b
if exist "!candidate!\release\" exit /b
rem Read the major version from JDK metadata rather than invoking Java.
set "javaMajor="
for /f "usebackq tokens=1,2 delims==" %%A in ("!candidate!\release") do if "%%A"=="JAVA_VERSION" (
    for /f "tokens=1 delims=.-+" %%M in ("%%~B") do set "javaMajor=%%M"
)
if not defined javaMajor exit /b
for /f "delims=0123456789" %%I in ("!javaMajor!") do exit /b
if defined javaMin if !javaMajor! LSS !javaMin! exit /b
if defined javaMax if !javaMajor! GTR !javaMax! exit /b
endlocal & set "JAVA_HOME=%candidate%"
exit /b
