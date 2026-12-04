<#
.SYNOPSIS
    Measures the Windows socket-denial filter on this machine, and leaves the machine as it found it.

.DESCRIPTION
    Run this from an ORDINARY PowerShell window, not an elevated one. The measuring has to run
    unelevated, because that is how AmberTheory launches a tool. The script raises one UAC prompt, at the
    very start, for `ambertheory-egress session`: that process installs the filter, waits to be told to
    stop, and removes it. Nothing else is elevated.

    In order:
      1. session - `ambertheory-egress session` starts elevated (the UAC prompt) and installs the filter.
      2. status  - `ambertheory-egress status`, unelevated: can an ordinary process see the filter is there?
      3. prove   - `ambertheory-egress prove`, unelevated: sockets under a tagged and an untagged token,
                   then every open Windows template both ways. Writes the evidence file.
      4. remove  - the session is told to stop and removes the filter.
      5. status  - unelevated again: the filter is gone.

    If the filter is already installed when the script starts, it measures what is there, installs
    nothing, removes nothing and raises no prompt.

    The filter blocks only a token that carries AmberTheory's egress SID, which nothing but AmberTheory's own
    launcher makes. It is persistent: unlike a throwaway session it would outlive a killed process,
    and `ambertheory-egress remove` from an elevated prompt takes it out.

    What ended the first elevated measurement on 2026-11-28 was this kind of script, not the filter:
    a redirected error stream under Windows PowerShell's Stop preference. So nothing native is
    redirected here, every exit code is read, a failed step still releases the filter, and -Rehearse
    runs every step with no administrator.

.PARAMETER Exe
    ambertheory-egress.exe. Defaults to the Release build under src\ambertheory-egress, built if it is missing.

.PARAMETER Evidence
    The evidence file to write. Defaults to src\ambertheory-egress\evidence\windows-egress-filter.json.

.PARAMETER Raw
    A directory for each template's own output, for reading by eye. It describes this machine, so it
    is never the evidence and never committed. Off unless named.

.PARAMETER Minutes
    The longest the session may hold the filter before removing it by itself.

.PARAMETER Rehearse
    Every step with no prompt and no filter: the session opens nothing, and the proof runs three
    templates under a token that carries no egress SID. What it measures is this script.
#>
[CmdletBinding()]
param(
    [string]$Exe,
    [string]$Evidence,
    [string]$Raw,
    [ValidateRange(5, 120)][int]$Minutes = 60,
    [switch]$Rehearse
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This window is elevated. Run the script from an ordinary PowerShell: the measurement must launch tools the way AmberTheory does, and the script asks for elevation itself, once, for the session alone.'
}

if (-not $Exe) {
    $Exe = Join-Path $repo 'src\ambertheory-egress\bin\Release\net10.0-windows\win-x64\ambertheory-egress.exe'
    if (-not (Test-Path $Exe)) {
        # The machine-wide dotnet may be an older SDK than this tree needs; AGENTS.md has the story.
        $dotnet = Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet\dotnet.exe'
        if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }
        # Self-contained: the elevated process starts with a fresh environment and must not depend
        # on a runtime only this user's shell knows how to find.
        & $dotnet build (Join-Path $repo 'src\ambertheory-egress\ambertheory-egress.csproj') -c Release -r win-x64 --self-contained -m:1 -p:UseSharedCompilation=false -nologo -v:q
        if ($LASTEXITCODE -ne 0) { throw "ambertheory-egress did not build (exit $LASTEXITCODE)." }
    }
}
if (-not (Test-Path $Exe)) { throw "missing $Exe" }
if (-not $Evidence) {
    $Evidence = if ($Rehearse) { Join-Path $env:TEMP 'ambertheory-egress-rehearsal.json' }
                else { Join-Path $repo 'src\ambertheory-egress\evidence\windows-egress-filter.json' }
}

$work = Join-Path $env:TEMP ("ambertheory-egress-proof-" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
$null = New-Item -ItemType Directory -Force -Path $work
$status = Join-Path $work 'session.status.json'
$stop = Join-Path $work 'session.stop'

# 0 present, 3 absent, 4 partial, 5 the engine could not say.
function Get-FilterState {
    $line = & $Exe status
    return [pscustomobject]@{ Code = $LASTEXITCODE; Line = "$line" }
}

function Read-Session {
    if (-not (Test-Path $status)) { return $null }
    try { return (Get-Content $status -Raw | ConvertFrom-Json) } catch { return $null }
}

function Wait-Session([string[]]$Until, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $state = $null
    while ((Get-Date) -lt $deadline) {
        $state = Read-Session
        if ($state -and $state.state -in $Until) { return $state }
        Start-Sleep -Milliseconds 300
    }
    return $state
}

$before = Get-FilterState
Write-Host "Before: $($before.Line)"
$alreadyThere = $before.Code -eq 0
if ($before.Code -notin 0, 3) {
    throw "The filter is neither installed nor absent ($($before.Line)). That is not a state this script should measure or repair: look at it with 'ambertheory-egress status' and remove it from an elevated prompt."
}

$sessionStarted = $false
$failure = $null
$removed = $false
try {
    if ($alreadyThere -and -not $Rehearse) {
        Write-Host '[1/5] session: the filter is already installed, so nothing is installed and nothing will be removed.' -ForegroundColor Cyan
    } else {
        if ($Rehearse) { Write-Host '[1/5] session: REHEARSAL - no prompt, nothing installed.' -ForegroundColor Yellow }
        else { Write-Host '[1/5] session: one UAC prompt, for ambertheory-egress. It installs the filter and waits.' -ForegroundColor Cyan }
        $arguments = "session --status `"$status`" --stop `"$stop`" --minutes $Minutes"
        try {
            if ($Rehearse) { $null = Start-Process -FilePath $Exe -ArgumentList ($arguments + ' --rehearse') -PassThru -WindowStyle Hidden }
            else { $null = Start-Process -FilePath $Exe -ArgumentList $arguments -Verb RunAs -PassThru }
        } catch {
            throw "The session was not started (the prompt was declined, or elevation is unavailable): $($_.Exception.Message)"
        }
        $sessionStarted = $true
        $session = Wait-Session -Until 'installed', 'failed' -Seconds 60
        if (-not $session -or $session.state -ne 'installed') {
            $why = if ($session) { $session.note } else { 'no status file appeared within 60 seconds' }
            throw "The session did not install the filter: $why. Nothing was measured."
        }
        Write-Host "      $($session.note)"
    }

    Write-Host ''
    Write-Host '[2/5] status: asked by an ordinary process' -ForegroundColor Cyan
    $during = Get-FilterState
    Write-Host "      $($during.Line)"
    if (-not $Rehearse -and $during.Code -ne 0) {
        throw "An ordinary process could not confirm the installed filter ($($during.Line)). The launcher would refuse every launch that needs it, so this is a failure of the design, not of this run."
    }

    Write-Host ''
    Write-Host '[3/5] prove' -ForegroundColor Cyan
    $prove = @('prove', '--out', $Evidence)
    if ($Raw) { $prove += @('--raw', $Raw) }
    if ($Rehearse) { $prove += @('--rehearse', '--only', 'compliance-audit-policy,net-dns-audit,network-proxy-config') }
    & $Exe @prove
    if ($LASTEXITCODE -ne 0) { throw "ambertheory-egress prove exited ${LASTEXITCODE}: read its verdict above and the evidence file." }
}
catch {
    # Kept, not rethrown yet: the filter still has to come out, and the last status is worth more
    # after a failure than after a success.
    $failure = $_
}
finally {
    if ($sessionStarted) {
        Write-Host ''
        Write-Host '[4/5] remove' -ForegroundColor Cyan
        Set-Content -Path $stop -Value 'done'
        $session = Wait-Session -Until 'removed', 'failed' -Seconds 60
        if ($session -and $session.state -eq 'removed') {
            $removed = $true
            Write-Host "      $($session.note)"
        } else {
            $note = if ($session) { $session.note } else { 'the session did not answer' }
            Write-Warning "The session did not report the filter removed ($note). From an elevated prompt: `"$Exe`" remove"
        }
    }
}

Write-Host ''
Write-Host '[5/5] status: afterwards' -ForegroundColor Cyan
$after = Get-FilterState
Write-Host "      $($after.Line)"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue

Write-Host ''
if ($failure) {
    Write-Warning "A step failed: $($failure.Exception.Message)"
    exit 1
}
if ($sessionStarted -and -not $Rehearse -and ($after.Code -ne 3 -or -not $removed)) {
    Write-Warning "The measurement finished, but the filter is not confirmed removed ($($after.Line))."
    exit 1
}
Write-Host "Done. Evidence: $Evidence" -ForegroundColor Green
# Said, not inherited: the last native command above is a status whose answer is 'absent', exit 3.
exit 0
