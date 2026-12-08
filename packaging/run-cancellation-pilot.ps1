# SPDX-License-Identifier: MIT OR Apache-2.0
# Option B in one command: the end-to-end cancellation proof on the real kernel, driven by a labelled
# synthetic control event (docs/FALCON-CANCELLATION-PILOT.md, "One-command run"). The operator runs it
# at a milestone. Two steps need guest root:
#   - it installs the committed witness and fixture in the guest as root;
#   - it derives the daemon outcome-key pin as root, unless -DaemonKeySha256 supplies one;
# -NoBuild uses the prepared Release outputs. No restore, SDK build, or external service is needed.
# -DryRun does everything else and starts no workload: it stages and hashes the committed bytes, reads
# what the guest has deployed and its ceiling, builds, makes and inspects the certificates, imports the
# pilot agent into a throwaway database, and starts and stops the A2A host on it.
# Evidence goes to the ignored private/, like the native witness check.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')][string]$Distro,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$DaemonKeySha256,
    [string]$DotNetPath = (Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet\dotnet.exe'),
    [switch]$NoBuild,
    [switch]$DryRun)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffff')
$run = Join-Path $repoRoot "private\cancellation-pilot-$stamp"
$state = Join-Path $run 'state'
$pilotDir = '/usr/local/lib/ambertheory/pilot'
$utf8 = New-Object Text.UTF8Encoding($false)
$sha256 = [Security.Cryptography.SHA256]::Create()
function Hex([byte[]]$bytes) { return ([BitConverter]::ToString($sha256.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant() }
function Random([int]$count) { $bytes = New-Object byte[] $count; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes); return $bytes }

# Reads and installs only; no shell between an argument and its program.
function Guest([string[]]$argv, [switch]$Root) {
    $prefix = @('-d', $Distro); if ($Root) { $prefix += @('-u', 'root') }
    $out = & wsl.exe @prefix -e @argv
    if ($LASTEXITCODE -ne 0) { throw "Guest command failed in '$Distro': $($argv -join ' ')" }
    return $out
}
function GuestTest([string[]]$argv) { & wsl.exe -d $Distro -e @argv; return $LASTEXITCODE -eq 0 }
function WslPath([string]$path) {
    $converted = & wsl.exe -d $Distro -e wslpath -a -u $path.Replace('\', '/')
    if ($LASTEXITCODE -ne 0 -or -not $converted) { throw "WSL distribution '$Distro' cannot map $path." }
    return ([string]$converted).Trim()
}

# Only the pilot clients trust this exact one-day leaf, by SHA-256 on its assigned port.
function New-PilotCertificate([string]$name, [string]$password) {
    $key = New-Object Security.Cryptography.RSACng 2048
    $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest("CN=AmberTheory cancellation pilot $name",
        $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = New-Object Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    $san.AddIpAddress([Net.IPAddress]::Loopback)
    $request.CertificateExtensions.Add($san.Build())
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($false, $false, 0, $true)))
    $usages = New-Object Security.Cryptography.OidCollection
    [void]$usages.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.1'))
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($usages, $false)))
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509KeyUsageExtension(
        [Security.Cryptography.X509Certificates.X509KeyUsageFlags]'DigitalSignature, KeyEncipherment', $true)))
    $now = [DateTimeOffset]::UtcNow
    $cert = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(1))
    $pfx = Join-Path $state "$name.pfx"
    [IO.File]::WriteAllBytes($pfx, $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
    $ip = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }
    $basic = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' }
    if (-not ($ip -match '127\.0\.0\.1') -or $basic.CertificateAuthority) { throw "Certificate $name is not an end-entity certificate for 127.0.0.1." }
    return [pscustomobject]@{ Pfx = $pfx; Sha256 = (Hex $cert.RawData) }
}
function Get-FreePort {
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop(); return $port
}
function Wait-Listening($process, [int]$port, [string]$log) {
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($process.HasExited) { throw "The A2A host exited ($($process.ExitCode)); see $log" }
        $client = New-Object Net.Sockets.TcpClient
        try { $client.Connect([Net.IPAddress]::Loopback, $port); return } catch { Start-Sleep -Milliseconds 250 } finally { $client.Dispose() }
    }
    throw "The A2A host did not listen within 60 s; see $log"
}

$sidecarDll = Join-Path $repoRoot 'src\ambertheory-alert-sidecar\bin\Release\net10.0\ambertheory-alert-sidecar.dll'
$mcpDll = Join-Path $repoRoot 'src\ambertheory-mcp\bin\Release\net10.0-windows\ambertheory-mcp.dll'
if (-not $NoBuild) {
    foreach ($project in 'src\ambertheory-alert-sidecar\ambertheory-alert-sidecar.csproj', 'src\ambertheory-mcp\ambertheory-mcp.csproj') {
        & $DotNetPath build (Join-Path $repoRoot $project) -c Release -m:1 -p:UseSharedCompilation=false -nologo -v:q
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $project" }
    }
}
# [WHY / INVARIANT]: Fail before installing anything in the guest. Never fall back to a restore on stage.
foreach ($built in $DotNetPath, $sidecarDll, $mcpDll) {
    if (-not (Test-Path -LiteralPath $built -PathType Leaf)) { throw "Missing $built. Prepare the Release builds online before using -NoBuild." }
}
$a2aHost = $null; $code = 2
$saved = @{}
foreach ($name in 'AMBERTHEORY_A2A_CALLER_TOKEN', 'AMBERTHEORY_A2A_CERT_PASSWORD', 'AMBERTHEORY_ALERT_CERT_PASSWORD', 'AMBERTHEORY_DB_PATH', 'DOTNET_CLI_TELEMETRY_OPTOUT', 'GIT_NO_LAZY_FETCH') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
New-Item -ItemType Directory -Path $state -Force | Out-Null
try {
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:GIT_NO_LAZY_FETCH = '1'
    # The committed bytes, not the CRLF working copy: the witness refuses to run unless its pin matches
    # its own file. Both files are ASCII, so git's lines rejoined with LF reproduce the blob, as checked.
    $staged = @{}
    foreach ($name in 'witness.py', 'workload_fixture.py') {
        $path = "native/experiments/alert-cancellation/$name"
        $lines = & git -C $repoRoot show "HEAD:$path"
        if ($LASTEXITCODE -ne 0) { throw "Cannot read $path at HEAD." }
        $file = Join-Path $state $name
        [IO.File]::WriteAllText($file, (($lines -join "`n") + "`n"), $utf8)
        if ((& git -C $repoRoot rev-parse "HEAD:$path") -ne (& git -C $repoRoot hash-object --no-filters -- $file)) { throw "Staged $name is not the committed blob." }
        $staged[$name] = Hex ([IO.File]::ReadAllBytes($file))
    }

    # AmberTheory's host reads the daemon token from the default distribution, and its leases run wherever that
    # daemon runs; native identities read from any other guest would name the wrong processes.
    $default = @((& wsl.exe -l -v) -replace "`0", '' | ForEach-Object { if ($_ -match '^\*\s+(\S+)') { $Matches[1] } })
    if ($default.Count -ne 1 -or $default[0] -ne $Distro) {
        throw "AmberTheory's host reaches the daemon of the default WSL distribution ($($default -join ', ')), not '$Distro'."
    }
    Write-Output "Guest '$Distro': $(Guest @('/usr/bin/python3', '--version'))"
    # The pilot templates run /usr/bin/python3 for 300 s; the ceiling shortens longer leases, never refuses them.
    $readable = GuestTest @('/usr/bin/test', '-r', '/etc/ambertheory/policy.json')
    if (-not $readable -and $DryRun) {
        Write-Output 'Ceiling: unavailable to the guest user. The live run checks as root.'
    } else {
        $ceiling = (Guest -Root:(-not $readable) @('/usr/bin/cat', '/etc/ambertheory/policy.json')) -join "`n" | ConvertFrom-Json
        $admits = @($ceiling.allowedExecPrefixes | Where-Object { '/usr/bin/python3'.StartsWith($(if ($_.EndsWith('/')) { $_ } else { "$_/" })) })
        if ($admits.Count -eq 0) { throw 'The guest ceiling does not admit /usr/bin/python3.' }
        if ($null -ne $ceiling.maxLeaseDurationSeconds -and $ceiling.maxLeaseDurationSeconds -lt 300) { throw "The guest ceiling caps leases below the pilot's 300 s." }
        Write-Output 'Ceiling: admits /usr/bin/python3 for 300 s.'
    }

    if (-not $DryRun) {
        foreach ($name in $staged.Keys) {
            Guest -Root @('/usr/bin/install', '-D', '-o', 'root', '-g', 'root', '-m', '0644', (WslPath (Join-Path $state $name)), "$pilotDir/$name") | Out-Null
        }
    }
    foreach ($name in $staged.Keys) {
        $target = "$pilotDir/$name"
        if (-not (GuestTest @('/usr/bin/test', '-f', $target))) {
            if ($DryRun) { Write-Output "Deployed ${name}: absent (the real run installs it)"; continue }
            throw "$target was not installed."
        }
        $deployed = ([string](Guest @('/usr/bin/sha256sum', $target))).Split(' ')[0]
        $owner = [string](Guest @('/usr/bin/stat', '-c', '%U:%a', $target))
        $verdict = if ($deployed -eq $staged[$name] -and $owner.Trim() -eq 'root:644') { 'the committed bytes, root:644' } else { "differs ($owner)" }
        if (-not $DryRun -and $verdict -ne 'the committed bytes, root:644') { throw "$target is not the committed bytes, root-owned 0644." }
        Write-Output "Deployed ${name}: $verdict"
    }

    if (-not $DaemonKeySha256 -and -not $DryRun) {
        # The pin comes from the guest's own key file before the run, never from the receipt under test.
        $line = [string](Guest -Root @('/bin/sh', '-c', 'openssl rsa -in /etc/ambertheory/outcome.key -RSAPublicKey_out -outform DER 2>/dev/null | sha256sum'))
        $DaemonKeySha256 = $line.Split(' ')[0]
        if ($DaemonKeySha256 -notmatch '^[0-9a-f]{64}$' -or $DaemonKeySha256 -eq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
            throw 'Could not derive the daemon outcome-key pin from /etc/ambertheory/outcome.key.'
        }
        Write-Verbose "Daemon outcome key (from the guest's key file): $DaemonKeySha256"
    }

    $password = [Convert]::ToBase64String((Random 24))
    $env:AMBERTHEORY_A2A_CERT_PASSWORD = $password; $env:AMBERTHEORY_ALERT_CERT_PASSWORD = $password
    $a2aCert = New-PilotCertificate 'a2a' $password
    $sidecarCert = New-PilotCertificate 'sidecar' $password
    Write-Verbose 'Generated separate 127.0.0.1 leaf pins for A2A and intake.'

    $env:AMBERTHEORY_DB_PATH = Join-Path $state 'pilot.db'
    $contract = Join-Path $repoRoot 'native\experiments\alert-cancellation\cancellation-pilot.contract.json'
    $imported = (& $DotNetPath $mcpDll import-agent --cancellation-pilot $contract) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $imported.contractSha256) { throw 'The pilot agent did not import.' }
    Write-Verbose "Pilot agent: $($imported.agentId)@$($imported.contractSha256)"

    $a2aPort = Get-FreePort; $sidecarPort = Get-FreePort
    while ($sidecarPort -eq $a2aPort) { $sidecarPort = Get-FreePort }
    $ownerBytes = Random 32
    $ownerToken = [Convert]::ToBase64String($ownerBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $config = [ordered]@{ schemaVersion = 1; agentId = $imported.agentId; agentVersion = $imported.contractSha256; port = $a2aPort
        certificateFile = $a2aCert.Pfx
        callers = @([ordered]@{ tenantId = 'pilot'; callerId = 'operator'; tokenSha256 = (Hex ([Text.Encoding]::ASCII.GetBytes($ownerToken)))
            skills = @('pilot_target', 'pilot_control'); expiresUtc = [DateTime]::UtcNow.AddHours(1).ToString('o') })
        maxConcurrentTasks = 2; maxTasks = 8; cancellationPilot = $true }
    $a2aJson = Join-Path $state 'a2a.json'
    [IO.File]::WriteAllText($a2aJson, (ConvertTo-Json -InputObject $config -Depth 5), $utf8)
    $hostLog = Join-Path $run 'a2a-host.err.log'
    $a2aHost = Start-Process -FilePath $DotNetPath -ArgumentList "`"$mcpDll`" a2a --configuration `"$a2aJson`"" -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $run 'a2a-host.out.log') -RedirectStandardError $hostLog
    $null = $a2aHost.Handle
    Wait-Listening $a2aHost $a2aPort $hostLog
    Write-Output "A2A host: listening on 127.0.0.1:$a2aPort with the pilot agent loaded."
    if ($DryRun) {
        $code = 0
        Write-Output "DRY RUN complete; no workload was started. $run"
        return
    }

    $request = [ordered]@{ version = 1; a2aPort = $a2aPort; a2aCertificateSha256 = $a2aCert.Sha256; sidecarPort = $sidecarPort
        sidecarCertificateFile = $sidecarCert.Pfx; sidecarCertificateSha256 = $sidecarCert.Sha256; distribution = $Distro
        guestWitnessPath = "$pilotDir/witness.py"; guestWitnessSha256 = $staged['witness.py']; daemonKeySha256 = $DaemonKeySha256
        timeoutSeconds = 60; operatorEvidenceReference = "b-synthetic-control-$stamp" }
    $requestJson = Join-Path $state 'request.json'
    [IO.File]::WriteAllText($requestJson, (ConvertTo-Json -InputObject $request), $utf8)
    $env:AMBERTHEORY_A2A_CALLER_TOKEN = $ownerToken
    & $DotNetPath $sidecarDll --orchestrate-cancellation-pilot $requestJson (Join-Path $run 'pilot')
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "The cancellation proof did not pass (exit $code); run directory: $run" }
    Write-Output "PASS_CANCELLATION_CHAIN; evidence: $(Join-Path $run 'pilot\evidence')"
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    try {
        if ($null -ne $a2aHost -and -not $a2aHost.HasExited) { $a2aHost.Kill(); $a2aHost.WaitForExit(5000) | Out-Null }
    } finally {
        Get-ChildItem -LiteralPath $state -Filter '*.pfx' | Remove-Item -Force
    }
}
