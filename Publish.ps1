#Requires -Version 7.0
<# .SYNOPSIS Builds and signs both single-executable distributions before replacing the installed copy. #>
[CmdletBinding()]
param([switch]$SkipLocalCopy, [switch]$SkipSigning)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $SkipLocalCopy -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = @('-NoProfile','-File',('"'+$PSCommandPath+'"'))
    if ($SkipSigning) { $arguments += '-SkipSigning' }
    $elevated = Start-Process pwsh -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments -Wait -PassThru
    if ($elevated.ExitCode -ne 0) { throw "Elevated publishing failed: $($elevated.ExitCode)." }
    return
}
$project = Join-Path $PSScriptRoot 'TorVpnForWindows.csproj'
$publish = Join-Path $PSScriptRoot 'publish'
$stage = NewTemp TorVpnPublish
$signing = 'C:\E\kp\aaBenimProgramlarim\Imza'
$destination = 'C:\E\kp\aaBenimProgramlarim\TorVpnForWindows\TorVpnForWindows.exe'
$requiredTools = @(
    'AppData\Tools\tor\tor.exe',
    'AppData\Tools\tor\pluggable_transports\lyrebird.exe',
    'AppData\Tools\tor\data\geoip',
    'AppData\Tools\tor\data\geoip6',
    'AppData\Tools\sing-box\sing-box.exe',
    'AppData\Tools\sing-box\wintun.dll'
)
foreach ($relTool in $requiredTools) {
    $fullTool = Join-Path $PSScriptRoot $relTool
    if (-not (Test-Path -LiteralPath $fullTool) -or (Get-Item -LiteralPath $fullTool).Length -le 0) {
        throw "Bundled tool missing or empty ($relTool). Run PrepareTools.ps1 first."
    }
}
if (Test-Path -LiteralPath $publish) {
    $resolved = (Resolve-Path -LiteralPath $publish).Path
    if ($resolved -ne [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'publish')) -or
        ((Get-Item -LiteralPath $resolved).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected publish directory.' }
    Add-Type -AssemblyName Microsoft.VisualBasic
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($resolved,
        [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,[Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
}
$variants = @(
    [pscustomobject]@{ Name='portable'; SelfContained='true'; File='TorVpnForWindows.exe' },
    [pscustomobject]@{ Name='framework-dependent'; SelfContained='false'; File='TorVpnForWindows-FrameworkDependent-RequiresNET10.exe' }
)
$files = @()
$artifactsRoot = Join-Path $stage 'artifacts'
foreach ($variant in $variants) {
    $output = Join-Path $stage $variant.Name
    dotnet publish $project -c Release -r win-x64 --self-contained $variant.SelfContained -p:PublishSingleFile=true "-p:ArtifactsPath=$artifactsRoot" -o $output --nologo
    if ($LASTEXITCODE -ne 0) { throw "Publish failed: $($variant.Name)." }
    $finalDirectory = Join-Path $publish $variant.Name
    New-Item -ItemType Directory -Path $finalDirectory -Force | Out-Null
    $file = Join-Path $finalDirectory $variant.File
    Copy-Item -LiteralPath (Join-Path $output 'TorVpnForWindows.exe') -Destination $file
    $files += $file
}
if (-not $SkipSigning) {
    & (Join-Path $signing 'Imzala.ps1') $files
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed.' }
    foreach ($file in $files) {
        if ((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'Valid') { throw "Invalid signature: $file" }
    }
    $trustFiles = @(Get-ChildItem -LiteralPath (Join-Path $signing 'Dagitim') -File | Where-Object { $_.Name -ne 'SignatureTrust.zip' } | ForEach-Object { $_.FullName })
    Compress-Archive -LiteralPath $trustFiles -DestinationPath (Join-Path $publish 'SignatureTrust.zip') -Force
}
if (-not $SkipLocalCopy) {
    if ($SkipSigning) { throw 'An unsigned build will not replace the installed application.' }
    $running = @(Get-Process | Where-Object { $_.Path -eq $destination })
    foreach ($process in $running) {
        if (-not $process.HasExited) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        }
        if (-not $process.WaitForExit(10000)) { throw "The installed process did not exit: $($process.Id)" }
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    $temporary = $destination + '.update'
    try {
        Copy-Item -LiteralPath $files[0] -Destination $temporary -Force
        [IO.File]::Move($temporary,$destination,$true)
    }
    finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary
        }
    }
    if ($running.Count) { Start-Process -FilePath $destination -ArgumentList '--connect' -Verb RunAs -WindowStyle Hidden }
}
Get-Item -LiteralPath $files | Select-Object FullName,Length
