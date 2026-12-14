@echo off
setlocal EnableExtensions
rem ===========================================================================
rem carl Windows x64 launcher (WSL2 interop)
rem
rem The bundled `carl` binary is a static Linux x64 (musl) ELF executable;
rem this launcher runs it through WSL2 interop (wsl.exe). A NATIVE Windows
rem x64 engine build is currently blocked by the Stage 0 line-15 transport
rem model issue (std.Io AFD kernel handles vs hand-rolled Winsock sockets in
rem carl's transport layer) - see BUILDLOG.md Stage 0. This package is the
rem shippable Windows x64 target until that refactor lands; it is honest
rem about being WSL-backed, not a native engine build.
rem
rem Requirements: WSL2 with a working distro + interop (wsl.exe on PATH).
rem Argument note: arguments are passed through to bash; quote arguments
rem that contain spaces yourself (e.g. carl.cmd download "my file.torrent").
rem ===========================================================================
set "CARL_DIR=%~dp0"
if "%CARL_DIR:~-1%"=="\" set "CARL_DIR=%CARL_DIR:~0,-1%"
for /f "usebackq delims=" %%i in (`wsl.exe -e bash -lc "wslpath -a '%CARL_DIR%\carl' | tr -d '\r'"`) do set "CARL_WSL=%%i"
if defined CARL_WSL goto :run
echo error: WSL2 interop unavailable - wsl.exe or wslpath failed. 1>&2
echo        Install WSL2 or use the Linux x64 package on a Linux host. 1>&2
exit /b 1
:run
wsl.exe -e bash -lc "'%CARL_WSL%' %*"
endlocal
