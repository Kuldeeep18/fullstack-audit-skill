# Install the fullstack-audit skill into your Claude skills directory.
#
#   .\install.ps1                    -> ~\.claude\skills\fullstack-audit\
#                                       (or $env:CLAUDE_CONFIG_DIR\skills\...)
#   .\install.ps1 -Project <path>    -> <path>\.claude\skills\fullstack-audit\
#   .\install.ps1 -Force             -> overwrite an existing install
#                                       without asking
[CmdletBinding()]
param(
    [string]$Project,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'fullstack-audit'
if (-not (Test-Path (Join-Path $src 'SKILL.md'))) {
    Write-Error "$src\SKILL.md not found - run this from a clone of the repo."
    exit 1
}

if ($Project) {
    $dest = Join-Path $Project '.claude\skills\fullstack-audit'
} elseif ($env:CLAUDE_CONFIG_DIR) {
    $dest = Join-Path $env:CLAUDE_CONFIG_DIR 'skills\fullstack-audit'
} else {
    $dest = Join-Path $HOME '.claude\skills\fullstack-audit'
}

if ((Test-Path $dest) -and -not $Force) {
    if ([Console]::IsInputRedirected) {
        [Console]::Error.WriteLine("error: $dest already exists. Re-run with -Force to overwrite.")
        exit 1
    }
    $answer = Read-Host "$dest already exists. Overwrite it? [y/N]"
    if ($answer -notmatch '^(y|yes)$') {
        Write-Host 'Not overwriting. Nothing changed.'
        exit 0
    }
}

$parent = Split-Path $dest -Parent
New-Item -ItemType Directory -Force -Path $parent | Out-Null
# Copy into a temp sibling first so a failed copy never leaves a
# half-installed skill behind, then swap it into place.
$tmp = Join-Path $parent ('.fullstack-audit-install.' + [System.IO.Path]::GetRandomFileName())
try {
    $staged = Join-Path $tmp 'fullstack-audit'
    New-Item -ItemType Directory -Force -Path $staged | Out-Null
    # The skill itself only - evals\ are test fixtures, not part of the install.
    Get-ChildItem $src | Where-Object { $_.Name -ne 'evals' } | ForEach-Object {
        Copy-Item $_.FullName -Destination $staged -Recurse
    }
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
    Move-Item $staged $dest
} finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
}

Write-Host "Installed fullstack-audit to $dest"
Write-Host 'Start a new Claude Code session to pick it up.'
Write-Host ''
Write-Host 'Prerequisites for the browser checks (skip if already installed):'
Write-Host '  npm i -g playwright && npx playwright install chromium'
