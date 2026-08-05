<#
.SYNOPSIS
    Saivio developer entry point.

.DESCRIPTION
    -Check runs every quality gate. Every step's exit code is inspected and
    failures accumulate, so the script names exactly what failed and exits
    non-zero. This is R6 in docs/02_architecture/ENGINEERING.md, written after
    a check script printed "All gates green" while type checking was failing:
    a gate that can lie is worse than no gate.

    Every tool is invoked as `python -m <tool>` rather than through its console
    shim (ruff.exe, pytest.exe). Those shims are unsigned and Windows
    Application Control blocks them on the target machine (R9).

.EXAMPLE
    .\run.ps1 -Check
#>
[CmdletBinding()]
param(
    [switch]$Check
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'   # gate failures are data, not exceptions

$CoreDir = Join-Path $PSScriptRoot 'apps\core'

function Invoke-Gate {
    param(
        [Parameter(Mandatory)][string]   $Name,
        [Parameter(Mandatory)][string[]] $Arguments
    )

    Write-Host "--- $Name" -ForegroundColor Cyan
    & python @Arguments
    $code = $LASTEXITCODE

    if ($code -ne 0) {
        Write-Host "    $Name FAILED (exit $code)" -ForegroundColor Red
        return $false
    }

    Write-Host "    $Name ok" -ForegroundColor Green
    return $true
}

if (-not $Check) {
    Write-Host 'Usage: .\run.ps1 -Check'
    exit 0
}

if (-not (Test-Path $CoreDir)) {
    Write-Host "Core directory not found: $CoreDir" -ForegroundColor Red
    exit 1
}

# mypy's incremental cache is a SQLite database. SQLite cannot operate on a
# OneDrive-synced path - it fails with "disk I/O error" - and this repository
# lives under OneDrive. Verified failure, not a precaution. Keep the cache in
# LOCALAPPDATA, mirroring how application databases are handled.
if (-not $env:MYPY_CACHE_DIR) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { $env:TEMP }
    $env:MYPY_CACHE_DIR = Join-Path $base 'Saivio\mypy_cache'
}

# Push/Pop rather than Set-Location: a previous version stranded the caller's
# shell in apps\core, so the next `.\run.ps1` could not be found.
Push-Location $CoreDir
try {
    $failed = @()

    if (-not (Invoke-Gate 'lint'   @('-m', 'ruff', 'check', '.')))              { $failed += 'lint' }
    if (-not (Invoke-Gate 'format' @('-m', 'ruff', 'format', '--check', '.')))  { $failed += 'format' }
    if (-not (Invoke-Gate 'types'  @('-m', 'mypy')))                            { $failed += 'types' }
    if (-not (Invoke-Gate 'tests'  @('-m', 'pytest')))                          { $failed += 'tests' }

    Write-Host ''
    if ($failed.Count -gt 0) {
        Write-Host ("GATES FAILED: {0}" -f ($failed -join ', ')) -ForegroundColor Red
        exit 1
    }

    Write-Host 'All gates green (lint, format, types, tests).' -ForegroundColor Green
    exit 0
}
finally {
    Pop-Location
}
