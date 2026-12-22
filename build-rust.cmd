@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "CARGO_TARGET_DIR=%CD%\target"
cargo build --release --locked -p kibo --bin kibo || goto failed
if not exist "dist" mkdir "dist"
copy /y "target\release\kibo.exe" "dist\kibo.exe" >nul || goto failed
echo Built: %CD%\dist\kibo.exe
popd
exit /b 0

:failed
popd
exit /b 1
