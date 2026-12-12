
$ErrorActionPreference = "Stop"

Write-Host "SearchSerialsVKS Go Builder" -ForegroundColor Cyan

go mod tidy
gofmt -w cmd internal
go test ./...

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "1"

go build `
    -trimpath `
    -ldflags="-s -w -H=windowsgui" `
    -o "dist/SearchSerialsVKS.exe" `
    ./cmd/searchserialsvks

if ($LASTEXITCODE -ne 0) {
    throw "Build failed"
}

Write-Host "Build completed!" -ForegroundColor Green
