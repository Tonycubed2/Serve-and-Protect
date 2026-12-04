$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
dotnet test -c Release
dotnet publish src/ServeAndProtect.App/ServeAndProtect.App.csproj -c Release -r win-x64 --self-contained false -o publish
Write-Host "Published to publish\ServeAndProtect.exe"
Write-Host "Run that executable as administrator. The first launch opens setup."
