# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (C) 2026 Platten Industries LLC.
#requires -Version 5.1
<#
.SYNOPSIS
    Generates or verifies packaging\THIRD-PARTY-LICENSES.txt from native\ambertheory-agent\Cargo.lock,
    vendored libbpf, and the WSL build guest's libelf, zlib and zstd copyright files.
#>
[CmdletBinding()]
param(
    [string]$Distribution,
    [string]$OutputPath,
    [switch]$Check
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $OutputPath) {
    $OutputPath = Join-Path $PSScriptRoot 'THIRD-PARTY-LICENSES.txt'
}
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    throw 'wsl.exe not found: generating or checking daemon third-party licenses requires the WSL build guest.'
}

$wslArgs = @()
if ($Distribution) { $wslArgs = @('-d', $Distribution) }

function ConvertTo-GuestPath([string]$WindowsPath) {
    $guest = (& wsl.exe @wslArgs -e wslpath -a $WindowsPath | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $guest) { throw "WSL could not resolve path: $WindowsPath" }
    return $guest
}

$outFull = [IO.Path]::GetFullPath($OutputPath)
$outDir = [IO.Path]::GetDirectoryName($outFull)
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$guestRoot = ConvertTo-GuestPath $root
$guestGenerator = ConvertTo-GuestPath (Join-Path $PSScriptRoot 'generate-third-party-licenses.py')

$runner = Join-Path ([IO.Path]::GetTempPath()) ('ambertheory-tpl-' + [guid]::NewGuid().ToString('N') + '.sh')
if ($Check) {
    if (-not (Test-Path -LiteralPath $outFull -PathType Leaf)) {
        throw "Missing third-party license file: $outFull"
    }
    $guestOut = ConvertTo-GuestPath $outFull
    $script = "exec 2>&1`npython3 '$guestGenerator' --repo-root '$guestRoot' --check '$guestOut'`n"
    [IO.File]::WriteAllText($runner, $script.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
    try {
        $guestRunner = ConvertTo-GuestPath $runner
        $output = (& wsl.exe @wslArgs -e sh $guestRunner | Out-String).Trim()
        $code = $LASTEXITCODE
        if ($output) { Write-Host $output }
        if ($code -ne 0) { throw "generate-third-party-licenses.py --check exited with code $code." }
    }
    finally {
        Remove-Item -LiteralPath $runner -Force -ErrorAction SilentlyContinue
    }
}
else {
    $tmpOut = Join-Path ([IO.Path]::GetTempPath()) ('ambertheory-tpl-out-' + [guid]::NewGuid().ToString('N') + '.txt')
    $guestTmpOut = ConvertTo-GuestPath ([IO.Path]::GetTempPath())
    $guestTmpFile = "$guestTmpOut/$([IO.Path]::GetFileName($tmpOut))"
    $script = "exec 2>&1`npython3 '$guestGenerator' --repo-root '$guestRoot' --output '$guestTmpFile'`n"
    [IO.File]::WriteAllText($runner, $script.Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
    try {
        $guestRunner = ConvertTo-GuestPath $runner
        $output = (& wsl.exe @wslArgs -e sh $guestRunner | Out-String).Trim()
        $code = $LASTEXITCODE
        if ($output) { Write-Host $output }
        if ($code -ne 0 -or -not (Test-Path -LiteralPath $tmpOut -PathType Leaf)) {
            throw "generate-third-party-licenses.py exited with code $code."
        }
        Copy-Item -LiteralPath $tmpOut -Destination $outFull -Force
        Write-Host "Updated $outFull ($((Get-Item -LiteralPath $outFull).Length) bytes)"
    }
    finally {
        Remove-Item -LiteralPath $runner -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
    }
}
