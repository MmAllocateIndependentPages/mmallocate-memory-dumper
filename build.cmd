@echo off
setlocal

set "HERE=%~dp0"

set "VCVARS="
if defined MMALLOCATE_VCVARS if exist "%MMALLOCATE_VCVARS%" set "VCVARS=%MMALLOCATE_VCVARS%"

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VCVARS if exist "%VSWHERE%" for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"

if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"

if not defined VCVARS (
    echo [mmallocate] vcvars64.bat not found 1>&2
    echo [mmallocate] set MMALLOCATE_VCVARS to your vcvars64.bat 1>&2
    exit /b 1
)

call "%VCVARS%" >nul 2>&1
if errorlevel 1 (
    echo [mmallocate] vcvars64.bat failed 1>&2
    exit /b 1
)

if not defined WDK_ROOT set "WDK_ROOT=%ProgramFiles(x86)%\Windows Kits\10\"
if not exist "%WDK_ROOT%build" if exist "%ProgramFiles%\Windows Kits\10\build" set "WDK_ROOT=%ProgramFiles%\Windows Kits\10\"
set "WDKContentRoot=%WDK_ROOT%"

set "WDK_VER="
for /f "delims=" %%v in ('dir /b /ad /o-n "%WDK_ROOT%build" 2^>nul') do if not defined WDK_VER if exist "%WDK_ROOT%Include\%%v\km\ntifs.h" set "WDK_VER=%%v"

set "WDK_VSV="
if defined WDK_VER for %%n in (18.0 17.0 16.0) do if not defined WDK_VSV if exist "%WDK_ROOT%build\%WDK_VER%\bin\Microsoft.DriverKit.Build.Tasks.%%n.dll" set "WDK_VSV=%%n"

set "WDKPROPS="
if defined WDK_VER set "WDKPROPS=%WDKPROPS% /p:WindowsTargetPlatformVersion=%WDK_VER% /p:TargetPlatformVersion_CO=10.0.22000.0"
if defined WDK_VSV set "WDKPROPS=%WDKPROPS% /p:VisualStudioVersion=%WDK_VSV%"

echo.
echo  [1/2] building mmallocate.sys
msbuild "%HERE%mmallocate.vcxproj" /nologo /m /p:Configuration=Release /p:Platform=x64%WDKPROPS% /v:minimal
if errorlevel 1 (
    echo [mmallocate] driver build failed 1>&2
    exit /b 1
)
if not exist "%HERE%build\out\mmallocate.sys" (
    echo [mmallocate] no build\out\mmallocate.sys 1>&2
    exit /b 1
)

echo.
echo  [2/2] building mmallocate.exe (GUI)

set "IMGUI=%HERE%imgui"
if not exist "%IMGUI%\imgui.cpp" (
    echo  cloning imgui...
    git clone --depth 1 https://github.com/ocornut/imgui.git "%IMGUI%" >nul 2>&1
    if not exist "%IMGUI%\imgui.cpp" (
        echo [mmallocate] imgui clone failed 1>&2
        exit /b 1
    )
)

if not exist "%HERE%build\obj\gui" mkdir "%HERE%build\obj\gui"

cl /nologo /std:c++20 /EHsc /W4 /O2 /MT /Zi ^
   /I"%IMGUI%" /I"%IMGUI%\backends" ^
   /I"%HERE%src\client" /I"%HERE%src\driver" /I"%HERE%src\Shared" ^
   /Fo"%HERE%build\obj\gui\\" /Fe"%HERE%build\out\mmallocate.exe" /Fd"%HERE%build\obj\gui\mmallocate.pdb" ^
   "%HERE%src\client\gui_main.cpp" ^
   "%IMGUI%\imgui.cpp" ^
   "%IMGUI%\imgui_draw.cpp" ^
   "%IMGUI%\imgui_tables.cpp" ^
   "%IMGUI%\imgui_widgets.cpp" ^
   "%IMGUI%\imgui_demo.cpp" ^
   "%IMGUI%\backends\imgui_impl_win32.cpp" ^
   "%IMGUI%\backends\imgui_impl_dx11.cpp" ^
   /link /SUBSYSTEM:WINDOWS d3d11.lib dxgi.lib user32.lib gdi32.lib

if errorlevel 1 (
    echo [mmallocate] GUI build failed 1>&2
    exit /b 1
)

if not exist "%HERE%release" mkdir "%HERE%release"
copy /Y "%HERE%build\out\mmallocate.sys" "%HERE%release\" >nul
copy /Y "%HERE%build\out\mmallocate.exe" "%HERE%release\" >nul

echo.
echo  imports (should only be ntoskrnl):
dumpbin /imports "%HERE%build\out\mmallocate.sys" | findstr /i "\.dll ntoskrnl"
echo.
echo  done:
echo    release\mmallocate.sys  (kernel driver)
echo    release\mmallocate.exe  (GUI client)
endlocal
exit /b 0
