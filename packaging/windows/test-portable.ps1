# SPDX-License-Identifier: MIT
# Qualify portable SDK zips: extract each into a path with spaces, check every
# file against checksums.json, require all six library variants, then build and
# run the MSBuild consumer through the extracted srt.props on x64. Nothing is
# installed and no machine environment variable is read or written.
param(
    [Parameter(Mandatory)][string]$Archives,
    [Parameter(Mandatory)][string]$Version,
    [ValidateSet('openssl','bcrypt')][string[]]$Backends = @('openssl','bcrypt')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$VS = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$VS) { throw 'Visual Studio C++ tools are required' }
$MSBuild = Join-Path $VS 'MSBuild/Current/Bin/MSBuild.exe'
foreach ($Backend in $Backends) {
    $Name = "robotweax-srt-$Version-windows-sdk-$Backend"
    $Zip = Join-Path $Archives "$Name-portable.zip"
    if (!(Test-Path $Zip)) { throw "Missing $Zip" }
    $Root = Join-Path $env:RUNNER_TEMP "Portable SDK $Backend"
    if (Test-Path $Root) { Remove-Item -Recurse -Force $Root }
    Expand-Archive -LiteralPath $Zip -DestinationPath $Root
    $Top = @(Get-ChildItem $Root)
    if ($Top.Count -ne 1 -or $Top[0].Name -cne $Name) { throw 'Portable zip must contain exactly one versioned folder' }
    $Sdk = $Top[0].FullName

    $Expected = Get-Content (Join-Path $Sdk 'checksums.json') -Raw | ConvertFrom-Json -AsHashtable
    $Files = @(Get-ChildItem $Sdk -Recurse -File | Where-Object Name -ne 'checksums.json')
    if ($Files.Count -ne $Expected.Count) { throw "$Backend zip and checksums.json list different files" }
    foreach ($File in $Files) {
        $Relative = $File.FullName.Substring($Sdk.Length + 1)
        if (!$Expected.ContainsKey($Relative)) { throw "Unlisted file $Relative" }
        if ((Get-FileHash -LiteralPath $File.FullName).Hash -cne $Expected[$Relative]) { throw "Checksum mismatch for $Relative" }
    }
    foreach ($Configuration in 'Debug','Release') {
        foreach ($Platform in 'Win32','x64','Arm64') {
            if (!(Test-Path "$Sdk/lib/$Configuration-$Platform/robotweax-srt.lib")) { throw "Missing $Configuration-$Platform library" }
        }
    }
    $HasOpenSSL = [bool]@(Get-ChildItem $Sdk -Recurse -File | Where-Object { $_.Name -match '(?i)libcrypto|openssl' }).Count
    if ($HasOpenSSL -ne ($Backend -eq 'openssl')) { throw "Unexpected OpenSSL content in the $Backend zip" }

    foreach ($Configuration in 'Debug','Release') {
        & $MSBuild "$PSScriptRoot/consumer/consumer.vcxproj" /nologo /t:Rebuild "/p:Configuration=$Configuration" /p:Platform=x64 "/p:ROBOTWEAX_SRT=$Sdk"
        if ($LASTEXITCODE -ne 0) { throw "Portable $Backend $Configuration consumer build failed" }
        & "$PSScriptRoot/consumer/out/$Configuration-x64/sdk-consumer.exe"
        if ($LASTEXITCODE -ne 0) { throw "Portable $Backend $Configuration consumer failed" }
    }
    Remove-Item -Recurse -Force $Root
}
