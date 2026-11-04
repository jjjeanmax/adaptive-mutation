<# Optional resumable range download. Stop the sequential transfer before use. #>
[CmdletBinding()]
param(
    [ValidateSet(4,8)][int]$Connections = 4,
    [ValidateRange(1,3600)][int]$ReadTimeoutSeconds = 120,
    [string]$IsoDirectory = 'F:\Recherche\EVE-NG\ISO',
    [uri]$Url = 'https://customers.eve-ng.net/eve-pro-prod-bm-7.4.0-2-full.iso',
    [long]$ExpectedBytes = 10549059584,
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$ExpectedSha256 = 'd87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$localTest = $Url.IsLoopback -and $Url.Scheme -eq 'http'
if (-not $localTest -and ($Url.AbsoluteUri -ne 'https://customers.eve-ng.net/eve-pro-prod-bm-7.4.0-2-full.iso' -or
    $ExpectedBytes -ne 10549059584 -or $ExpectedSha256 -ne 'd87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0')) {
    throw 'Production URL, size and checksum must match the reviewed official ISO.'
}
if ($ExpectedBytes -lt $Connections) { throw 'Expected length is too small.' }
$isoRoot = [IO.Path]::GetFullPath($IsoDirectory).TrimEnd('\')
if (-not $localTest -and $isoRoot -ine 'F:\Recherche\EVE-NG\ISO') { throw 'Unexpected production destination.' }
foreach ($candidate in @($isoRoot,(Join-Path $isoRoot '.parts'))) {
    $cursor = $candidate
    while ($cursor -and $cursor -ne [IO.Path]::GetPathRoot($cursor)) {
        if (Test-Path -LiteralPath $cursor) {
            if ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Destination contains a reparse point: $cursor"
            }
        }
        $cursor = Split-Path -Path $cursor -Parent
    }
}
if (-not $localTest) {
    $physicalDisks = @(Get-Partition -DriveLetter F | Get-Disk)
    if (@($physicalDisks | Where-Object { [string]$_.HealthStatus -ne 'Healthy' }).Count) { throw 'Physical disk is not Healthy.' }
    $volume = Get-Volume -DriveLetter F
    Write-Output "Storage: $($volume.FileSystem), $($volume.HealthStatus), $($volume.OperationalStatus -join ','); no repair performed."
    if ($volume.SizeRemaining -lt 2*$ExpectedBytes) { throw 'Need space for range parts and final assembled ISO.' }
}
New-Item -ItemType Directory -Path $isoRoot -Force | Out-Null
$isoName = 'eve-pro-prod-bm-7.4.0-2-full.iso'
$finalIso = Join-Path $isoRoot $isoName
$sequentialPartial = $finalIso + '.partial'
$assembling = $finalIso + '.assembling'
$partsRoot = Join-Path (Join-Path $isoRoot '.parts') ($ExpectedSha256.ToLowerInvariant()+'-'+$Connections)
if (Test-Path -LiteralPath $finalIso) {
    if ((Get-Item -LiteralPath $finalIso).Length -eq $ExpectedBytes -and
        (Get-FileHash -LiteralPath $finalIso -Algorithm SHA256).Hash -ieq $ExpectedSha256) {
        Write-Output "Verified ISO already exists: $finalIso"; return
    }
    throw 'Existing final ISO differs; file preserved.'
}
Add-Type -AssemblyName System.Net.Http
$client = [Net.Http.HttpClient]::new()
try {
    $probe = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$Url)
    $probe.Headers.Range = [Net.Http.Headers.RangeHeaderValue]::new(0,0)
    $response = $client.SendAsync($probe,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
    try {
        $range = $response.Content.Headers.ContentRange
        if ([int]$response.StatusCode -ne 206 -or $null -eq $range -or
            $range.From -ne 0 -or $range.To -ne 0 -or $range.Length -ne $ExpectedBytes) {
            throw 'Server did not honor the exact bytes=0-0 probe; retain/resume sequential download instead.'
        }
    } finally { $response.Dispose(); $probe.Dispose() }
} finally { $client.Dispose() }
New-Item -ItemType Directory -Path $partsRoot -Force | Out-Null
$downloadLock = [IO.File]::Open((Join-Path $partsRoot 'download.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
$jobs = @()
try {
    if (Test-Path -LiteralPath $sequentialPartial) {
        $exclusive = [IO.File]::Open($sequentialPartial,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        $exclusive.Dispose()
        $preserved = $finalIso + '.sequential.partial'
        if (Test-Path -LiteralPath $preserved) { $preserved = $finalIso + '.sequential.'+[guid]::NewGuid().ToString('N')+'.partial' }
        Move-Item -LiteralPath $sequentialPartial -Destination $preserved
        Write-Output "Sequential bytes preserved: $preserved"
    }
    $worker = {
        param([string]$Address,[long]$From,[long]$To,[long]$Total,[string]$PartPath,[int]$ReadTimeoutSeconds)
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName System.Net.Http
        # Some .NET Framework HTTP streams ignore ReadAsync cancellation while idle.
        # Race every read against a separate timer and close the socket on inactivity.
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
public static class EveIsoReadDeadline {
    public static async Task<int> ReadAsync(Stream stream, byte[] buffer, int seconds, CancellationToken cancellation) {
        using (var readCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        using (var timerCancellation = new CancellationTokenSource()) {
            Task<int> read = stream.ReadAsync(buffer, 0, buffer.Length, readCancellation.Token);
            Task timer = Task.Delay(TimeSpan.FromSeconds(seconds), timerCancellation.Token);
            try {
                Task completed = await Task.WhenAny(read, timer).ConfigureAwait(false);
                if (!Object.ReferenceEquals(completed, read)) {
                    // Observe a later socket/cancellation failure without waiting on a stuck read.
                    Task observer = read.ContinueWith(faulted => { var ignored = faulted.Exception; },
                        CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                    try { stream.Dispose(); } finally { readCancellation.Cancel(); }
                    throw new TimeoutException("HTTP body read was inactive for " + seconds + " seconds; retained bytes will be resumed.");
                }
                return await read.ConfigureAwait(false);
            } finally { timerCancellation.Cancel(); }
        }
    }
}
'@
        $wanted = $To-$From+1
        for ($attempt=1; $attempt -le 4; $attempt++) {
            $current = if (Test-Path -LiteralPath $PartPath) { (Get-Item -LiteralPath $PartPath).Length } else { [long]0 }
            if ($current -gt $wanted) { throw 'Existing range part is oversized; preserved.' }
            if ($current -eq $wanted) { return [pscustomobject]@{part=$PartPath;bytes=$current;status='complete'} }
            $http = [Net.Http.HttpClient]::new(); $reply=$null; $request=$null; $inputStream=$null; $outputStream=$null
            $cancellation = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(30))
            try {
                $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$Address)
                $actualStart = $From+$current
                $request.Headers.Range = [Net.Http.Headers.RangeHeaderValue]::new($actualStart,$To)
                $reply = $http.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancellation.Token).GetAwaiter().GetResult()
                $contentRange = $reply.Content.Headers.ContentRange
                if ([int]$reply.StatusCode -ne 206 -or $null -eq $contentRange -or
                    $contentRange.From -ne $actualStart -or $contentRange.To -ne $To -or $contentRange.Length -ne $Total -or
                    $reply.Content.Headers.ContentLength -ne ($To-$actualStart+1)) {
                    throw 'Invalid HTTP range response: nothing from this response appended.'
                }
                $inputStream = $reply.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $outputStream = [IO.File]::Open($PartPath,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
                $buffer = New-Object byte[] (1MB)
                while (($count=[EveIsoReadDeadline]::ReadAsync($inputStream,$buffer,$ReadTimeoutSeconds,$cancellation.Token).GetAwaiter().GetResult()) -gt 0) {
                    if ($outputStream.Length+$count -gt $wanted) { throw 'Range response exceeds expected extent.' }
                    $outputStream.Write($buffer,0,$count)
                }
                if ($outputStream.Length -ne $wanted) { throw 'Range response ended early; bytes retained for resume.' }
                return [pscustomobject]@{part=$PartPath;bytes=$outputStream.Length;status='downloaded'}
            } catch {
                if ($attempt -eq 4) { throw }
                Start-Sleep -Seconds 2
            } finally {
                if ($outputStream) { $outputStream.Dispose() }; if ($inputStream) { $inputStream.Dispose() }
                if ($reply) { $reply.Dispose() }; if ($request) { $request.Dispose() }
                $cancellation.Dispose(); $http.Dispose()
            }
        }
    }
    $parts = @()
    $chunkSize = [long][math]::Ceiling($ExpectedBytes/[double]$Connections)
    for ($index=0; $index -lt $Connections; $index++) {
        $from=[long]($index*$chunkSize); $to=[long][math]::Min($ExpectedBytes-1,$from+$chunkSize-1)
        $partPath=Join-Path $partsRoot ('part-{0:D2}.bin' -f $index)
        if ((Test-Path -LiteralPath $partPath) -and ((Get-Item -LiteralPath $partPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Range part is a reparse point.' }
        $parts += [pscustomobject]@{path=$partPath;bytes=$to-$from+1}
        $jobs += Start-Job -ScriptBlock $worker -ArgumentList @($Url.AbsoluteUri,$from,$to,$ExpectedBytes,$partPath,$ReadTimeoutSeconds)
    }
    $pending=@($jobs)
    while ($pending.Count -gt 0) {
        $finished=Wait-Job -Job $pending -Any -Timeout 10
        if ($null -eq $finished) { continue }
        Receive-Job -Job $finished -Wait -ErrorAction Stop
        $pending=@($pending | Where-Object { $_.Id -ne $finished.Id })
    }
    foreach ($part in $parts) {
        if (-not (Test-Path -LiteralPath $part.path) -or (Get-Item -LiteralPath $part.path).Length -ne $part.bytes) { throw 'A range part is incomplete.' }
    }
    if (Test-Path -LiteralPath $assembling) {
        $oldAssembly=$assembling+'.previous.'+[guid]::NewGuid().ToString('N')
        Move-Item -LiteralPath $assembling -Destination $oldAssembly
        Write-Output "Previous assembly preserved: $oldAssembly"
    }
    $destination=[IO.File]::Open($assembling,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        foreach ($part in $parts) {
            $source=[IO.File]::OpenRead($part.path)
            try { $source.CopyTo($destination,1MB) } finally { $source.Dispose() }
        }
    } finally { $destination.Dispose() }
    if ((Get-Item -LiteralPath $assembling).Length -ne $ExpectedBytes -or
        (Get-FileHash -LiteralPath $assembling -Algorithm SHA256).Hash -ine $ExpectedSha256) {
        throw 'Assembled ISO checksum/size mismatch. All files retained; final ISO not published.'
    }
    if (Test-Path -LiteralPath $finalIso) { throw 'Final ISO appeared during transfer; neither file overwritten.' }
    Move-Item -LiteralPath $assembling -Destination $finalIso
    Write-Output "VERIFIED ISO: $finalIso; bytes=$ExpectedBytes; SHA256=$ExpectedSha256"
} finally {
    $jobs | Where-Object { $_.State -eq 'Running' } | Stop-Job
    $jobs | Remove-Job -Force
    $downloadLock.Dispose()
}
