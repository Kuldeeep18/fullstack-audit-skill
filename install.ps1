<#
.SYNOPSIS
    Install the fullstack-audit skill into your Claude skills directory.

.DESCRIPTION
    Copies the skill (without evals, caches, or OS junk files) into
    ~/.claude/skills/fullstack-audit/, or into $env:CLAUDE_CONFIG_DIR/skills
    when that variable is set. An existing install is moved aside first and
    restored if the replacement fails.

.PARAMETER Project
    Install into <Project>/.claude/skills/fullstack-audit/ instead of the
    global skills directory.

.PARAMETER Force
    Overwrite an existing install without asking.

.EXAMPLE
    .\install.ps1

.EXAMPLE
    .\install.ps1 -Project C:\path\to\project

.EXAMPLE
    .\install.ps1 -Force
#>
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

if ($PSBoundParameters.ContainsKey('Project') -and [string]::IsNullOrWhiteSpace($Project)) {
    [Console]::Error.WriteLine('error: -Project needs a path')
    exit 2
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

function Test-SkillJunkName {
    param([string]$Name)
    if ($Name -in @('__pycache__', '.DS_Store', 'Thumbs.db', 'desktop.ini')) {
        return $true
    }
    if ($Name.StartsWith('._')) {
        return $true
    }
    $extension = [System.IO.Path]::GetExtension($Name)
    return $extension -in @('.pyc', '.pyo')
}

function Copy-SkillTree {
    param(
        [string]$From,
        [string]$To
    )
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    Get-ChildItem -Force $From | ForEach-Object {
        if ($_.Name -eq 'evals') {
            return
        }
        if (Test-SkillJunkName $_.Name) {
            return
        }
        $target = Join-Path $To $_.Name
        if ($_.PSIsContainer) {
            Copy-SkillTree -From $_.FullName -To $target
        } else {
            Copy-Item $_.FullName -Destination $target
        }
    }
}

$parent = Split-Path $dest -Parent
New-Item -ItemType Directory -Force -Path $parent | Out-Null
# Copy into a temp sibling first so a failed copy never leaves a
# half-installed skill behind, then swap it into place.
$tmp = Join-Path $parent ('.fullstack-audit-install.' + [System.IO.Path]::GetRandomFileName())
$backup = $null
try {
    $staged = Join-Path $tmp 'fullstack-audit'
    Copy-SkillTree -From $src -To $staged
    if (Test-Path $dest) {
        $backup = Join-Path $parent ('.fullstack-audit-backup.' + [System.IO.Path]::GetRandomFileName())
        Move-Item $dest $backup
    }
    try {
        Move-Item $staged $dest
        if ($backup -and (Test-Path $backup)) {
            Remove-Item $backup -Recurse -Force
            $backup = $null
        }
    } catch {
        if ($backup -and (Test-Path $backup) -and -not (Test-Path $dest)) {
            Move-Item $backup $dest
            $backup = $null
        }
        throw
    }
} finally {
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    if ($backup -and (Test-Path $backup) -and -not (Test-Path $dest)) {
        Move-Item $backup $dest
    }
}

Write-Host "Installed fullstack-audit to $dest"
Write-Host 'Start a new Claude Code session to pick it up.'
Write-Host ''
Write-Host 'Prerequisites for the browser checks (skip if already installed):'
Write-Host '  npm i -g playwright && npx playwright install chromium'
