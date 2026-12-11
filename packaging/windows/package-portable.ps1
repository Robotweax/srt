# SPDX-License-Identifier: MIT
# Create the portable SDK zip from the exact tree the installer compiles. The
# archive holds one top-level folder with the same files and checksums.json;
# entries are sorted and carry one fixed timestamp, so equal trees give equal
# bytes. It changes nothing on the machine: no environment variable, no
# uninstaller and no upgrade checks.
param(
    [Parameter(Mandatory)][string]$SdkRoot,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateSet('openssl','bcrypt')][string]$Backend,
    [Parameter(Mandatory)][string]$Destination,
    # Unix seconds for every entry, normally the source commit time.
    [Parameter(Mandatory)][long]$Timestamp
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid SDK version' }
$SdkRoot = (Resolve-Path $SdkRoot).Path
$Name = "robotweax-srt-$Version-windows-sdk-$Backend"
New-Item -ItemType Directory $Destination -Force | Out-Null
$Zip = Join-Path ([IO.Path]::GetFullPath($Destination)) "$Name-portable.zip"
if (Test-Path $Zip) { throw "Refusing to replace $Zip" }

# The payload must be exactly what checksums.json describes.
$Expected = Get-Content (Join-Path $SdkRoot 'checksums.json') -Raw | ConvertFrom-Json -AsHashtable
$Files = @(Get-ChildItem $SdkRoot -Recurse -File | ForEach-Object {
    [pscustomobject]@{ Full = $_.FullName; Relative = $_.FullName.Substring($SdkRoot.Length + 1) }
} | Sort-Object { $_.Relative.Replace('\','/') } -CaseSensitive)
$Payload = @($Files | Where-Object Relative -ne 'checksums.json')
if ($Payload.Count -ne $Expected.Count) { throw 'SDK tree and checksums.json list different files' }
foreach ($File in $Payload) {
    if (!$Expected.ContainsKey($File.Relative)) { throw "Unlisted SDK file $($File.Relative)" }
    if ((Get-FileHash -LiteralPath $File.Full).Hash -cne $Expected[$File.Relative]) { throw "Checksum mismatch for $($File.Relative)" }
}
foreach ($Required in @('srt.props','srt-backend.props','include/srt/srt.h','LICENSE.txt')) {
    if (!(Test-Path (Join-Path $SdkRoot $Required))) { throw "Missing $Required" }
}
foreach ($Configuration in 'Debug','Release') {
    foreach ($Platform in 'Win32','x64','Arm64') {
        if (!(Test-Path (Join-Path $SdkRoot "lib/$Configuration-$Platform/robotweax-srt.lib"))) { throw "Missing $Configuration-$Platform library" }
    }
}

$Time = [DateTimeOffset]::FromUnixTimeSeconds($Timestamp)
$Stream = [IO.File]::Open($Zip, [IO.FileMode]::CreateNew)
try {
    $Archive = [IO.Compression.ZipArchive]::new($Stream, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($File in $Files) {
            $Entry = $Archive.CreateEntry("$Name/" + $File.Relative.Replace('\','/'), [IO.Compression.CompressionLevel]::Optimal)
            $Entry.LastWriteTime = $Time
            $Output = $Entry.Open()
            try {
                $Source = [IO.File]::OpenRead($File.Full)
                try { $Source.CopyTo($Output) } finally { $Source.Dispose() }
            } finally { $Output.Dispose() }
        }
    } finally { $Archive.Dispose() }
} finally { $Stream.Dispose() }
Get-Item $Zip
