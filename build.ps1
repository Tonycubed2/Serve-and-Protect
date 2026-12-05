param(
    [string]$Output = "publish",
    [switch]$SkipTests
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not $SkipTests) { dotnet test -c Release; if ($LASTEXITCODE -ne 0) { throw "Tests failed" } }
# The tray app and the service share one folder (the installer copies it to C:\Program Files\Serve and Protect).
dotnet publish src/ServeAndProtect.App/ServeAndProtect.App.csproj -c Release -r win-x64 --self-contained false -o $Output
if ($LASTEXITCODE -ne 0) { throw "Publishing the app failed" }
dotnet publish src/ServeAndProtect.Service/ServeAndProtect.Service.csproj -c Release -r win-x64 --self-contained false -o $Output
if ($LASTEXITCODE -ne 0) { throw "Publishing the service failed" }
[xml]$props = Get-Content (Join-Path $PSScriptRoot "Directory.Build.props")
$version = ($props.Project.PropertyGroup | Where-Object { $_.Version } | Select-Object -First 1).Version
Write-Host "Published Serve and Protect $version to $Output"

$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($iscc) {
    $source = (Resolve-Path $Output).Path
    $outDir = Join-Path $PSScriptRoot "installer-output"
    & $iscc "/DAppVersion=$version" "/DSourceDir=$source" "/DOutputDir=$outDir" (Join-Path $PSScriptRoot "installer\ServeAndProtect.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }
    $setup = Join-Path $outDir "ServeAndProtect-Setup-$version.exe"
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  ServeAndProtect-Setup-$version.exe" | Set-Content -Encoding ascii "$setup.sha256"
    Write-Host "Installer: $setup"
} else {
    Write-Host "Inno Setup 6 was not found, so no installer was built. Install it from jrsoftware.org to build ServeAndProtect-Setup-$version.exe."
}
