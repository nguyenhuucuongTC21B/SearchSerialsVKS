
@echo off
setlocal

title SearchSerialsVKS V2.0 PRO Builder

echo ==========================================
echo       SearchSerialsVKS GO EDITION
echo ==========================================

where go >nul 2>nul
if errorlevel 1 (
    echo ERROR: Go is not installed.
    pause
    exit /b 1
)

echo.
echo [1/4] Downloading dependencies...
go mod tidy
if errorlevel 1 goto error

echo.
echo [2/4] Formatting source...
gofmt -w cmd internal
if errorlevel 1 goto error

echo.
echo [3/4] Running tests...
go test ./...
if errorlevel 1 goto error

echo.
echo [4/4] Building Windows application...

if not exist dist mkdir dist

set CGO_ENABLED=1
set GOOS=windows
set GOARCH=amd64

go build -trimpath -ldflags="-s -w -H=windowsgui" ^
-o dist\SearchSerialsVKS.exe ^
./cmd/searchserialsvks

if errorlevel 1 goto error

echo.
echo BUILD SUCCESSFUL
echo Output: dist\SearchSerialsVKS.exe
pause
exit /b 0

:error
echo.
echo BUILD FAILED. Check the error above.
pause
exit /b 1
