param(
    [switch]$IncludeLinuxServer = $true,
    [switch]$CreateZip = $true,
    [string]$SignThumbprint = "",
    [string]$CertPfxPath = "",
    [string]$CertPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Ensure user-local toolchains are on PATH if installed via .toolchains
$GoBin = Join-Path $env:USERPROFILE ".toolchains\go\bin"
$DotnetBin = Join-Path $env:USERPROFILE ".toolchains\dotnet"
$ZigBin = Join-Path $env:USERPROFILE ".toolchains\zig"
if (Test-Path $GoBin) { $env:PATH = "$GoBin;$env:PATH" }
if (Test-Path $DotnetBin) { $env:PATH = "$DotnetBin;$env:PATH" }
if (Test-Path $ZigBin) { $env:PATH = "$ZigBin;$env:PATH" }

$DistWin = Join-Path $Root "dist\VortuVPN"
$DistWinServer = Join-Path $Root "dist\server-win-x64"
$DistLinux = Join-Path $Root "dist\linux-amd64"
$WintunDir = Join-Path $Root ".tools\wintun\bin\amd64"
$WintunSrc = Join-Path $WintunDir "wintun.dll"

New-Item -ItemType Directory -Force -Path $DistWin | Out-Null
New-Item -ItemType Directory -Force -Path $DistWinServer | Out-Null
New-Item -ItemType Directory -Force -Path $DistLinux | Out-Null

Write-Host "[1/5] Compiling native C WFP Kill-Switch & App Guard (VortuVPN.Wfp.dll)..." -ForegroundColor Cyan
$WfpSrc = Join-Path $Root "native\VortuVPN.Wfp\wfp_killswitch.c"
$WfpRc  = Join-Path $Root "native\VortuVPN.Wfp\version.rc"
$WfpRes = Join-Path $env:TEMP "vortuvpn-wfp-version.res"
$WfpOut = Join-Path $DistWin "VortuVPN.Wfp.dll"
$WfpInputs = @($WfpSrc)
$WinSdkRc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter "rc.exe" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\x64\\" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName
if ($WinSdkRc -and (Test-Path $WfpRc)) {
    & $WinSdkRc /nologo /fo $WfpRes $WfpRc
    if ($LASTEXITCODE -eq 0 -and (Test-Path $WfpRes)) { $WfpInputs += $WfpRes }
}
zig cc -target x86_64-windows-gnu -shared -O2 -Wall -Wextra @WfpInputs -lfwpuclnt -o $WfpOut
if ($LASTEXITCODE -ne 0) { throw "VortuVPN.Wfp.dll compilation failed with exit code $LASTEXITCODE" }
Remove-Item -Force $WfpRes -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $DistWin "*.lib") -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $DistWin "*.exp") -ErrorAction SilentlyContinue

Write-Host "[2/5] Ensuring Wintun Layer-3 driver (wintun.dll)..." -ForegroundColor Cyan
if (-not (Test-Path $WintunSrc)) {
    New-Item -ItemType Directory -Force -Path $WintunDir | Out-Null
    $WintunZip = Join-Path $env:TEMP "wintun-0.14.1.zip"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $WintunZip
    $ExtractTmp = Join-Path $env:TEMP "wintun-extract"
    if (Test-Path $ExtractTmp) { Remove-Item -Recurse -Force $ExtractTmp }
    Expand-Archive -Path $WintunZip -DestinationPath $ExtractTmp -Force
    Copy-Item (Join-Path $ExtractTmp "wintun\bin\amd64\wintun.dll") $WintunSrc -Force
    Remove-Item -Recurse -Force $ExtractTmp -ErrorAction SilentlyContinue
    Remove-Item -Force $WintunZip -ErrorAction SilentlyContinue
}
Copy-Item $WintunSrc (Join-Path $DistWin "wintun.dll") -Force

Write-Host "[2b/5] Staging portable OpenVPN 2.6 runtime + Wintun support..." -ForegroundColor Cyan
$OvpnMsiDir = Join-Path $Root ".tools\openvpn_msi"
$OvpnBinSrc = Join-Path $OvpnMsiDir "OpenVPN\bin"
if (-not (Test-Path (Join-Path $OvpnBinSrc "openvpn.exe"))) {
    New-Item -ItemType Directory -Force -Path $OvpnMsiDir | Out-Null
    $OvpnMsi = Join-Path $env:TEMP "openvpn-2.6.14.msi"
    Invoke-WebRequest -Uri "https://swupdate.openvpn.net/community/releases/OpenVPN-2.6.14-I001-amd64.msi" -OutFile $OvpnMsi -UseBasicParsing
    $msiProc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/a `"$OvpnMsi`" /qn TARGETDIR=`"$OvpnMsiDir`"" -Wait -PassThru
    Remove-Item -Force $OvpnMsi -ErrorAction SilentlyContinue
    if ($msiProc.ExitCode -ne 0 -or -not (Test-Path (Join-Path $OvpnBinSrc "openvpn.exe"))) {
        throw "OpenVPN MSI extraction failed (exit code $($msiProc.ExitCode))."
    }
}
$OvpnDist = Join-Path $DistWin "openvpn"
$OvpnSslDist = Join-Path $OvpnDist "ssl\modules"
New-Item -ItemType Directory -Force -Path $OvpnDist | Out-Null
New-Item -ItemType Directory -Force -Path $OvpnSslDist | Out-Null
foreach ($f in @("openvpn.exe", "libcrypto-3-x64.dll", "libssl-3-x64.dll", "libpkcs11-helper-1.dll", "vcruntime140.dll")) {
    $srcFile = Join-Path $OvpnBinSrc $f
    if (-not (Test-Path $srcFile)) { throw "Required OpenVPN runtime binary missing: $srcFile" }
    Copy-Item $srcFile (Join-Path $OvpnDist $f) -Force
}
$LegacySrc = Join-Path $OvpnMsiDir "OpenVPN\ssl\modules\legacy.dll"
if (Test-Path $LegacySrc) { Copy-Item $LegacySrc (Join-Path $OvpnSslDist "legacy.dll") -Force }
Copy-Item $WintunSrc (Join-Path $OvpnDist "wintun.dll") -Force

Write-Host "[3/5] Building Go Wintun client core & self-hosted server..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "engine")
try {
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    go mod tidy
    if ($LASTEXITCODE -ne 0) { throw "go mod tidy failed with exit code $LASTEXITCODE" }
    go build -ldflags="-s -w" -o (Join-Path $DistWin "vortuvpn-core.exe") ./cmd/vortuvpn-core
    if ($LASTEXITCODE -ne 0) { throw "vortuvpn-core build failed with exit code $LASTEXITCODE" }

    go build -ldflags="-s -w" -o (Join-Path $DistWinServer "vortuvpn-server.exe") ./cmd/vortuvpn-server
    if ($LASTEXITCODE -ne 0) { throw "vortuvpn-server (windows) build failed with exit code $LASTEXITCODE" }

    if ($IncludeLinuxServer) {
        $env:GOOS = "linux"
        $env:GOARCH = "amd64"
        go build -ldflags="-s -w" -o (Join-Path $DistLinux "vortuvpn-server") ./cmd/vortuvpn-server
        if ($LASTEXITCODE -ne 0) { throw "vortuvpn-server (linux) build failed with exit code $LASTEXITCODE" }
    }
}
finally {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

Write-Host "[4/5] Publishing self-contained C# .NET 8 WPF App (VortuVPN.exe)..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "src")
try {
    dotnet publish .\VortuVPN.App\VortuVPN.App.csproj -c Release -r win-x64 --self-contained true -o $DistWin
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
}

if ($SignThumbprint -ne "" -or $CertPfxPath -ne "") {
    Write-Host "[4b/5] Authenticode signing VortuVPN binaries..." -ForegroundColor Cyan
    $signtool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\x64\\" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty FullName
    if (-not $signtool) { throw "signtool.exe not found in Windows Kits 10 SDK." }

    $signTargets = @(
        (Join-Path $DistWin "VortuVPN.Wfp.dll"),
        (Join-Path $DistWin "vortuvpn-core.exe"),
        (Join-Path $DistWinServer "vortuvpn-server.exe"),
        (Join-Path $DistWin "VortuVPN.Core.dll"),
        (Join-Path $DistWin "VortuVPN.dll"),
        (Join-Path $DistWin "VortuVPN.exe")
    ) | Where-Object { Test-Path $_ }

    foreach ($target in $signTargets) {
        if ($CertPfxPath -ne "") {
            $signArgs = @("sign", "/fd", "SHA256", "/f", $CertPfxPath, "/tr", $TimestampUrl, "/td", "SHA256")
            if ($CertPassword -ne "") { $signArgs += @("/p", $CertPassword) }
            $signArgs += $target
            & $signtool @signArgs
        } else {
            & $signtool sign /fd SHA256 /sha1 $SignThumbprint /tr $TimestampUrl /td SHA256 $target
        }
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $target with exit code $LASTEXITCODE" }
    }
}

if ($CreateZip) {
    Write-Host "[5/5] Packaging portable archives (Desktop + Browser Extension)..." -ForegroundColor Cyan
    Get-ChildItem -Path $DistWin -Include *.pdb,*.lib,*.exp -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    Remove-Item -Force (Join-Path $DistWin "vortuvpn-server.exe") -ErrorAction SilentlyContinue
    $ZipOut = Join-Path $Root "dist\VortuVPN-win-x64.zip"
    if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
    Compress-Archive -Path (Join-Path $DistWin "*") -DestinationPath $ZipOut -CompressionLevel Optimal

    $ExtDir = Join-Path $Root "extension"
    $ExtZip = Join-Path $Root "dist\VortuVPN-Extension.zip"
    if (Test-Path $ExtDir) {
        $MetaDir = Join-Path $ExtDir "_metadata"
        if (Test-Path $MetaDir) { Remove-Item -Recurse -Force $MetaDir -ErrorAction SilentlyContinue }
        if (Test-Path $ExtZip) { Remove-Item -Force $ExtZip }
        Compress-Archive -Path (Join-Path $ExtDir "*") -DestinationPath $ExtZip -CompressionLevel Optimal
    }
}

Write-Host ""
Write-Host "Build completed successfully!" -ForegroundColor Green
Write-Host "  Desktop Client: $DistWin\VortuVPN.exe (Self-Contained, Non-Admin UI)"
Write-Host "  Go Tunnel Core: $DistWin\vortuvpn-core.exe (Windows Service + Wintun)"
Write-Host "  C WFP Library:  $DistWin\VortuVPN.Wfp.dll"
Write-Host "  Win Server:     $DistWinServer\vortuvpn-server.exe"
if ($IncludeLinuxServer) {
    Write-Host "  Linux Server:   $DistLinux\vortuvpn-server"
}
