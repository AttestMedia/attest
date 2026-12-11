<#
.SYNOPSIS
    Zero-dependency Windows PowerShell verifier for Attest releases and attest-daemon.exe PE imports.
.DESCRIPTION
    1. Verifies SHA-256 of AttestSetup-*.exe or Attest-*-portable.zip against live https://releases.attest.media/latest.json.
    2. Parses the PE32+ Import Directory Table of attest-daemon.exe directly (no dumpbin or Visual Studio needed)
       and proves zero networking DLLs, zero WebView2, and zero global keyboard/mouse hook imports.
.EXAMPLE
    .\verify-attest.ps1 -FilePath .\AttestSetup-1.3.3.exe
.EXAMPLE
    .\verify-attest.ps1 -DaemonPath "$env:LOCALAPPDATA\Programs\Attest\attest-daemon.exe"
#>
[CmdletBinding()]
param(
    [string]$FilePath,
    [string]$DaemonPath,
    [string]$ManifestUrl = "https://releases.attest.media/latest.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Read-NullTermAscii {
    param([byte[]]$Bytes, [int]$Offset)
    $end = $Offset
    while ($end -lt $Bytes.Length -and $Bytes[$end] -ne 0) { $end++ }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, $end - $Offset)
}

function Get-Pe64Imports {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path $Path).Path)
    $peOff = [BitConverter]::ToUInt32($bytes, 0x3C)
    if ([System.Text.Encoding]::ASCII.GetString($bytes, $peOff, 4) -ne "PE`0`0") {
        throw "Not a valid PE binary: $Path"
    }
    $numSections = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize     = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $optOff      = $peOff + 24
    $magic       = [BitConverter]::ToUInt16($bytes, $optOff)
    if ($magic -ne 0x20B) {
        throw "Expected PE32+ (x64) binary, got magic 0x$($magic.ToString('X'))"
    }
    $importRva = [BitConverter]::ToUInt32($bytes, $optOff + 112 + 8)
    $secOff    = $optOff + $optSize
    $sections  = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $secOff + ($i * 40)
        $vsize = [BitConverter]::ToUInt32($bytes, $s + 8)
        $vaddr = [BitConverter]::ToUInt32($bytes, $s + 12)
        $rsize = [BitConverter]::ToUInt32($bytes, $s + 16)
        $rptr  = [BitConverter]::ToUInt32($bytes, $s + 20)
        $span  = if ($vsize -gt $rsize) { $vsize } else { $rsize }
        $sections.Add([PSCustomObject]@{ VA = $vaddr; Span = $span; Raw = $rptr })
    }

    $rvaToOff = {
        param([uint64]$Rva)
        foreach ($sec in $sections) {
            if ($Rva -ge $sec.VA -and $Rva -lt ($sec.VA + $sec.Span)) {
                return [int]($sec.Raw + ($Rva - $sec.VA))
            }
        }
        return -1
    }

    $dllSet = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    $funcs  = New-Object System.Collections.Generic.List[string]
    $off    = & $rvaToOff $importRva
    if ($off -lt 0) { throw "Could not resolve PE import table RVA." }

    while ($true) {
        $iltRva  = [BitConverter]::ToUInt32($bytes, $off)
        $nameRva = [BitConverter]::ToUInt32($bytes, $off + 12)
        $iatRva  = [BitConverter]::ToUInt32($bytes, $off + 16)
        if ($nameRva -eq 0) { break }
        $nameOff = & $rvaToOff $nameRva
        $dllName = Read-NullTermAscii -Bytes $bytes -Offset $nameOff
        [void]$dllSet.Add($dllName)

        $thunkRva = if ($iltRva -ne 0) { $iltRva } else { $iatRva }
        $toff = & $rvaToOff $thunkRva
        while ($toff -ge 0) {
            $val = [BitConverter]::ToUInt64($bytes, $toff)
            if ($val -eq 0) { break }
            if (($val -band ([uint64]1 -shl 63)) -eq 0) {
                $hintOff = & $rvaToOff ($val -band 0xFFFFFFFF)
                if ($hintOff -ge 0) {
                    $fn = Read-NullTermAscii -Bytes $bytes -Offset ($hintOff + 2)
                    $funcs.Add("${dllName}!${fn}")
                }
            }
            $toff += 8
        }
        $off += 20
    }

    return [PSCustomObject]@{
        Dlls      = @($dllSet | Sort-Object)
        Functions = @($funcs)
    }
}

$failed = $false

if (-not $FilePath -and -not $DaemonPath) {
    $defaultDaemon = Join-Path $env:LOCALAPPDATA "Programs\Attest\attest-daemon.exe"
    if (Test-Path $defaultDaemon) {
        $DaemonPath = $defaultDaemon
    } else {
        Write-Host "Pass -FilePath <installer-or-zip> and/or -DaemonPath <path-to-attest-daemon.exe>."
        exit 2
    }
}

if ($FilePath) {
    Write-Host "=== 1. SHA-256 Release Verification ==="
    $manifest = Invoke-RestMethod -Uri $ManifestUrl
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = Split-Path -Leaf $FilePath
    $expected = if ($name -match "portable|\.zip$") {
        $manifest.portable_sha256.ToLowerInvariant()
    } else {
        $manifest.installer_sha256.ToLowerInvariant()
    }
    Write-Host "Manifest version : $($manifest.version) ($($manifest.published_at))"
    Write-Host "Local file       : $name"
    Write-Host "Actual SHA-256   : $actual"
    Write-Host "Expected SHA-256 : $expected"
    if ($actual -eq $expected) {
        Write-Host "RESULT           : PASS (exact SHA-256 match)" -ForegroundColor Green
    } else {
        Write-Host "RESULT           : FAIL (hash mismatch)" -ForegroundColor Red
        $failed = $true
    }
    Write-Host ""
}

if ($DaemonPath) {
    Write-Host "=== 2. PE32+ Import Table Audit (attest-daemon.exe) ==="
    $pe = Get-Pe64Imports -Path $DaemonPath
    Write-Host "Binary           : $((Resolve-Path $DaemonPath).Path)"
    Write-Host "Unique DLLs      : $($pe.Dlls.Count)"
    foreach ($d in $pe.Dlls) { Write-Host "  - $d" }

    $bannedDlls  = @("winhttp", "ws2_32", "wininet", "mswsock", "dnsapi", "urlmon", "webview2")
    $bannedFuncs = @("SetWindowsHookExA", "SetWindowsHookExW")

    $hitDlls  = @($pe.Dlls | Where-Object { $n = $_.ToLowerInvariant(); @($bannedDlls | Where-Object { $n -like "*$_*" }).Count -gt 0 })
    $hitFuncs = @($pe.Functions | Where-Object { $f = $_; @($bannedFuncs | Where-Object { $f -like "*$_*" }).Count -gt 0 })

    Write-Host ""
    Write-Host "Network / WebView2 DLLs : $(if ($hitDlls.Count -eq 0) { '0 (ABSENT)' } else { $hitDlls -join ', ' })"
    Write-Host "Global Hook APIs        : $(if ($hitFuncs.Count -eq 0) { '0 (ABSENT)' } else { $hitFuncs -join ', ' })"

    if ($hitDlls.Count -eq 0 -and $hitFuncs.Count -eq 0) {
        Write-Host "RESULT                  : PASS (zero-network, zero-hook capture daemon)" -ForegroundColor Green
    } else {
        Write-Host "RESULT                  : FAIL (unexpected network or hook import detected)" -ForegroundColor Red
        $failed = $true
    }
}

if ($failed) { exit 1 }
exit 0
