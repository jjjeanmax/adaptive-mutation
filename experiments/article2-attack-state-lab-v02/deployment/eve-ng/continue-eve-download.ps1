<# Bounded supervision of the reviewed range downloader; existing parts are reused. #>
[CmdletBinding()]
param(
    [ValidateSet(4,8)][int]$Connections = 8,
    [ValidateRange(1,100)][int]$MaxAttempts = 12,
    [ValidateRange(1,3600)][int]$InitialBackoffSeconds = 15,
    [ValidateRange(1,3600)][int]$MaxBackoffSeconds = 120,
    [ValidateRange(1,3600)][int]$ReadTimeoutSeconds = 120,
    [ValidateRange(1,60)][int]$LockPollSeconds = 5,
    [string]$HelperPath = '',
    [switch]$LocalTest,
    [string]$TestRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$isoRoot = 'F:\Recherche\EVE-NG\ISO'
$expectedBytes = [long]10549059584
$expectedSha256 = 'd87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0'
$reviewedHelper = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'download-eve-iso-parallel.ps1'))
if (-not $HelperPath) { $HelperPath = $reviewedHelper }
$HelperPath = [IO.Path]::GetFullPath($HelperPath)
if ($InitialBackoffSeconds -gt $MaxBackoffSeconds) { throw 'Invalid configuration: initial backoff exceeds its maximum.' }
if ($LocalTest) {
    if (-not $TestRoot) { throw 'Local tests require a dedicated TestRoot.' }
    $isoRoot = [IO.Path]::GetFullPath($TestRoot).TrimEnd('\')
    if (-not $HelperPath.StartsWith($isoRoot+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Local test helper must be inside TestRoot.'
    }
} elseif ($TestRoot -or $HelperPath -ine $reviewedHelper) {
    throw 'Production configuration requires the adjacent reviewed helper and fixed F: destination.'
}
if (-not (Test-Path -LiteralPath $HelperPath -PathType Leaf)) { throw 'Reviewed downloader helper was not found.' }
foreach ($candidate in @($isoRoot,$HelperPath)) {
    $cursor = $candidate
    while ($cursor -and $cursor -ne [IO.Path]::GetPathRoot($cursor)) {
        if ((Test-Path -LiteralPath $cursor) -and
            ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Configuration contains a reparse point: $cursor"
        }
        $cursor = Split-Path -Path $cursor -Parent
    }
}
New-Item -ItemType Directory -Path $isoRoot -Force | Out-Null
$partsRoot = Join-Path (Join-Path $isoRoot '.parts') ($expectedSha256+'-'+$Connections)
$downloadLockPath = Join-Path $partsRoot 'download.lock'
$runnerLockPath = Join-Path $isoRoot 'continue-eve-download.lock'
$logPath = Join-Path $isoRoot 'continue-eve-download.log'
$statusPath = Join-Path $isoRoot 'continue-eve-download.status.json'
$finalIso = Join-Path $isoRoot 'eve-pro-prod-bm-7.4.0-2-full.iso'
foreach ($path in @($partsRoot,$runnerLockPath,$logPath,$statusPath)) {
    if ((Test-Path -LiteralPath $path) -and
        ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Destination contains a reparse point: $path"
    }
}
$runnerLock = [IO.File]::Open($runnerLockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$attempt = 0

function Write-RunnerLog([string]$Message) {
    $line = [DateTime]::UtcNow.ToString('o')+' '+$Message
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    Write-Output $line
}

function Write-RunnerStatus([string]$State,[string]$Reason='',[int]$NextRetrySeconds=0) {
    $partBytes = [long]0
    if (Test-Path -LiteralPath $partsRoot) {
        foreach ($part in @(Get-ChildItem -LiteralPath $partsRoot -Filter 'part-*.bin' -File)) {
            $partBytes += $part.Length
        }
    }
    $record = [ordered]@{
        timestamp_utc=[DateTime]::UtcNow.ToString('o'); status=$State;
        attempt=$attempt; max_attempts=$MaxAttempts; reason=$Reason;
        next_retry_seconds=$NextRetrySeconds; part_bytes=$partBytes;
        expected_bytes=$expectedBytes; final_iso=$finalIso; process_id=$PID
    }
    $temporaryStatus = $statusPath+'.'+$PID+'.tmp'
    $record | ConvertTo-Json | Set-Content -LiteralPath $temporaryStatus -Encoding UTF8
    Move-Item -LiteralPath $temporaryStatus -Destination $statusPath -Force
}

function Test-SharingViolation($Exception) {
    for ($current=$Exception; $null -ne $current; $current=$current.InnerException) {
        if (($current.HResult -band 0xffff) -in @(32,33)) { return $true }
    }
    return $false
}

function Wait-DownloadOwner {
    $reported = $false
    while (Test-Path -LiteralPath $downloadLockPath) {
        if ((Get-Item -LiteralPath $downloadLockPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Download lock is a reparse point.'
        }
        try {
            $probe = [IO.File]::Open($downloadLockPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
            $probe.Dispose()
            return
        } catch {
            if (-not (Test-SharingViolation $_.Exception)) { throw }
            Write-RunnerStatus 'waiting_for_download' 'Another downloader owns the range lock; attempts are unchanged.'
            if (-not $reported) {
                Write-RunnerLog 'Waiting for the active downloader; no process will be stopped.'
                $reported = $true
            }
            Start-Sleep -Seconds $LockPollSeconds
        }
    }
}

function Test-TerminalFailure([string]$Message) {
    # Never retry integrity/configuration/storage failures as ordinary network loss.
    return $Message -match '(?i)checksum|hash mismatch|SHA256.*mismatch|size mismatch|invalid HTTP range|range response exceeds|existing range part is oversized|existing final ISO differs|final ISO appeared|reparse point|unexpected production destination|production URL|expected length|invalid configuration|parameter binding|cannot bind parameter|validation argument|physical disk|not Healthy|need space|not enough space|insufficient disk|disk.*full|I/O device error|device is not ready|write.protected|cyclic redundancy|access.*denied|UnauthorizedAccess|cannot find.*path|path.*not.*found|directory.*not.*found|helper returned without a final ISO'
}

try {
    Write-RunnerLog "Supervisor started; maximum $MaxAttempts attempts, $Connections connections; saved parts are retained."
    while ($attempt -lt $MaxAttempts) {
        Wait-DownloadOwner
        $attempt++
        Write-RunnerStatus 'running' 'Invoking reviewed downloader with existing range parts.'
        Write-RunnerLog "Attempt $attempt/$MaxAttempts started."
        try {
            & $HelperPath -Connections $Connections -IsoDirectory $isoRoot -ReadTimeoutSeconds $ReadTimeoutSeconds |
                ForEach-Object { Write-RunnerLog ([string]$_) }
            # The reviewed helper returns normally only after its pinned size/SHA256 check.
            if (-not (Test-Path -LiteralPath $finalIso -PathType Leaf)) {
                throw 'Downloader helper returned without a final ISO; verification is incomplete.'
            }
            Write-RunnerStatus 'verified' 'Reviewed downloader completed its size and SHA256 verification.'
            Write-RunnerLog "VERIFIED: $finalIso"
            return
        } catch {
            $failure = $_.Exception.ToString()
            if (($failure -match 'download\.lock') -and (Test-SharingViolation $_.Exception)) {
                $attempt--
                Write-RunnerLog 'Another downloader acquired the lock during handoff; waiting without consuming an attempt.'
                continue
            }
            Write-RunnerLog "Attempt $attempt failed: $failure"
            if ((Test-TerminalFailure $failure) -or $attempt -ge $MaxAttempts) {
                Write-RunnerStatus 'failed' $failure
                throw
            }
            $delay = [int][Math]::Min($MaxBackoffSeconds,$InitialBackoffSeconds*[Math]::Pow(2,[Math]::Min(20,$attempt-1)))
            Write-RunnerStatus 'backoff' $failure $delay
            Write-RunnerLog "Retrying saved parts in $delay seconds."
            Start-Sleep -Seconds $delay
        }
    }
} catch {
    Write-RunnerStatus 'failed' $_.Exception.ToString()
    throw
} finally {
    $runnerLock.Dispose()
}
