<#
.SYNOPSIS
Inspect, download, prepare or boot the dedicated EVE-NG Lab02 VM.
.DESCRIPTION
Default action Inspect reads metadata only. The other actions are separate:
Download resumes only its dedicated ISO; Prepare creates an absent split sparse
VMDK and VMX; Start boots that VM in the VMware GUI. No OS unattended install,
filesystem repair, deletion, physical-disk passthrough or credential setup.
#>
[CmdletBinding()]
param(
    [ValidateSet('Inspect','Download','Prepare','Start')]
    [string]$Action = 'Inspect',
    [switch]$AllowFilesystemWarning
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$targetRoot = [IO.Path]::GetFullPath('F:\Recherche\EVE-NG')
$isoName = 'eve-pro-prod-bm-7.4.0-2-full.iso'
$isoUrl = 'https://customers.eve-ng.net/eve-pro-prod-bm-7.4.0-2-full.iso'
$expectedHash = 'd87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0'
$isoDir = Join-Path $targetRoot 'iso'
$vmDir = Join-Path $targetRoot 'vm'
$isoPath = Join-Path $isoDir $isoName
$partialIso = $isoPath + '.partial'
$diskPath = Join-Path $vmDir 'EVE-NG-Lab02.vmdk'
$vmxPath = Join-Path $vmDir 'EVE-NG-Lab02.vmx'
$templatePath = Join-Path $PSScriptRoot 'EVE-NG-Lab02.vmx.template'
$vmwareDir = 'C:\Program Files (x86)\VMware\VMware Workstation'
$vmwarePath = Join-Path $vmwareDir 'vmware.exe'
$diskManager = Join-Path $vmwareDir 'vmware-vdiskmanager.exe'
$vmrunPath = Join-Path $vmwareDir 'vmrun.exe'

function Assert-ContainedPath([string]$Path) {
    $absolutePath = [IO.Path]::GetFullPath($Path)
    if ($absolutePath -ne $targetRoot -and
        -not $absolutePath.StartsWith($targetRoot + '\',[StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escapes dedicated EVE target: $absolutePath"
    }
    $cursor = $absolutePath
    while ($cursor -and $cursor -ne [IO.Path]::GetPathRoot($cursor)) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Target path contains a reparse point: $cursor"
            }
        }
        $cursor = Split-Path -Path $cursor -Parent
    }
}

function Assert-ExistingFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Required file missing: $Path" }
}

function Assert-IsoHash([string]$Path) {
    Assert-ExistingFile $Path
    $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "ISO SHA256 mismatch. Existing file preserved: $Path; expected $expectedHash; got $actualHash"
    }
    Write-Output "ISO verified SHA256=$actualHash"
}

function Assert-SplitVirtualDisk {
    Assert-ExistingFile $diskPath
    if ((Get-Item -LiteralPath $diskPath).Length -gt 1MB) { throw 'Expected a small split-VMDK descriptor.' }
    $descriptor = [IO.File]::ReadAllText($diskPath)
    if ($descriptor -notmatch 'createType\s*=\s*"twoGbMaxExtentSparse"') {
        throw 'Existing disk is not the required split sparse VMDK; preserved without modification.'
    }
    $extents = [regex]::Matches($descriptor,'(?m)^RW\s+(\d+)\s+SPARSE\s+"([^"]+)"')
    if ($extents.Count -eq 0) { throw 'Split VMDK has no readable extents.' }
    $sectorCount = [long]0
    foreach ($extent in $extents) {
        $extentName = $extent.Groups[2].Value
        if ($extentName -notmatch '^EVE-NG-Lab02-s[0-9]+\.vmdk$') { throw 'Unexpected VMDK extent path.' }
        $extentPath = Join-Path $vmDir $extentName
        Assert-ContainedPath $extentPath
        Assert-ExistingFile $extentPath
        $sectorCount += [long]$extent.Groups[1].Value
    }
    if ($sectorCount * 512 -ne 120GB) { throw 'Existing VMDK capacity differs from the planned 120 GiB.' }
}

function Assert-ManagedVmx {
    Assert-ExistingFile $vmxPath
    $configText = [IO.File]::ReadAllText($vmxPath)
    $requiredSettings = @{
        'displayName' = 'EVE-NG-Lab02'; 'guestOS' = 'ubuntu-64';
        'numvcpus' = '12'; 'memsize' = '32768'; 'vhv.enable' = 'TRUE';
        'ethernet0.connectionType' = 'nat'; 'ethernet1.present' = 'FALSE';
        'scsi0:0.fileName' = 'EVE-NG-Lab02.vmdk'
    }
    $requiredSettings['pciBridge0.present'] = 'TRUE'
    foreach ($bridgeIndex in 4..7) {
        $requiredSettings['pciBridge'+$bridgeIndex+'.present'] = 'TRUE'
        $requiredSettings['pciBridge'+$bridgeIndex+'.virtualDev'] = 'pcieRootPort'
        $requiredSettings['pciBridge'+$bridgeIndex+'.functions'] = '8'
    }
    foreach ($key in $requiredSettings.Keys) {
        $pattern = '(?mi)^' + [regex]::Escape($key) + '\s*=\s*"' +
                   [regex]::Escape($requiredSettings[$key]) + '"\s*$'
        if ($configText -notmatch $pattern) { throw "Existing VMX setting mismatch: $key; file preserved." }
    }
}

foreach ($checkedPath in @($targetRoot,$isoDir,$vmDir,$isoPath,$partialIso,$diskPath,$vmxPath)) {
    Assert-ContainedPath $checkedPath
}
if (-not (Test-Path -LiteralPath 'F:\' -PathType Container)) { throw 'External drive F: is unavailable.' }
$volume = Get-Volume -DriveLetter F
$disks = @(Get-Partition -DriveLetter F | Get-Disk)
$inspection = [ordered]@{
    action = $Action; target = $targetRoot; iso_url = $isoUrl; iso_sha256 = $expectedHash;
    filesystem = $volume.FileSystem; volume_health = [string]$volume.HealthStatus;
    volume_status = [string]($volume.OperationalStatus -join ','); free_gib = [math]::Round($volume.SizeRemaining/1GB,1);
    physical_disks = @($disks | Select-Object Number,FriendlyName,HealthStatus,OperationalStatus);
    vmware = $vmwarePath; vmware_present = (Test-Path -LiteralPath $vmwarePath);
    iso_present = (Test-Path -LiteralPath $isoPath); partial_download_present = (Test-Path -LiteralPath $partialIso);
    vmx_present = (Test-Path -LiteralPath $vmxPath); vmdk_present = (Test-Path -LiteralPath $diskPath)
}
$inspection | ConvertTo-Json -Depth 5
if ($Action -eq 'Inspect') { return }
if (@($disks | Where-Object { [string]$_.HealthStatus -ne 'Healthy' }).Count -gt 0) {
    throw 'Physical-disk health is not Healthy; stop before creating or starting the VM.'
}
if ([string]$volume.HealthStatus -ne 'Healthy' -or [string]($volume.OperationalStatus -join ',') -notmatch '^OK$') {
    Write-Warning "External filesystem reports $($volume.HealthStatus) / $($volume.OperationalStatus -join ','). No repair is performed."
    if (-not $AllowFilesystemWarning) {
        throw 'Use -AllowFilesystemWarning only after reviewing the read-only filesystem check; no automatic repair/reformat.'
    }
}
Assert-ExistingFile $vmwarePath
Assert-ExistingFile $diskManager
Assert-ExistingFile $vmrunPath

if ($Action -eq 'Download') {
    if (Test-Path -LiteralPath $isoPath) {
        Assert-IsoHash $isoPath
        Write-Output 'Verified ISO already exists; download skipped.'
        return
    }
    if ($volume.SizeRemaining -lt 15GB) { throw 'At least 15 GiB free is required before the ISO download.' }
    New-Item -ItemType Directory -Path $isoDir -Force | Out-Null
    $curlPath = (Get-Command curl.exe -ErrorAction Stop).Source
    & $curlPath --fail --location --continue-at - --retry 3 --retry-delay 5 --connect-timeout 30 --output $partialIso $isoUrl
    if ($LASTEXITCODE -ne 0) { throw 'ISO download incomplete; .partial file retained for resume.' }
    Assert-IsoHash $partialIso
    if (Test-Path -LiteralPath $isoPath) { throw 'Final ISO appeared during download; neither file will be overwritten.' }
    Move-Item -LiteralPath $partialIso -Destination $isoPath
    Write-Output "Verified ISO available at $isoPath"
    return
}

if ($Action -eq 'Prepare') {
    if (Test-Path -LiteralPath $isoPath) {
        Assert-IsoHash $isoPath
    } else {
        Write-Warning 'Verified ISO is not yet available. Disk/configuration may be prepared while downloading; Start remains blocked until the final ISO passes SHA256.'
    }
    Assert-ExistingFile $templatePath
    if ($volume.SizeRemaining -lt 120GB) { throw 'At least 120 GiB free is required for future virtual disk growth.' }
    New-Item -ItemType Directory -Path $vmDir -Force | Out-Null
    if (Test-Path -LiteralPath ($vmxPath + '.lck')) { throw 'VM appears locked/running; stop before preparing.' }
    if (Test-Path -LiteralPath $diskPath) {
        Assert-SplitVirtualDisk
        Write-Output 'Existing split virtual disk validated; creation skipped.'
    } else {
        $previousExtents = @(Get-ChildItem -LiteralPath $vmDir -Filter 'EVE-NG-Lab02*.vmdk' -File)
        if ($previousExtents.Count -gt 0) { throw 'Orphaned VMDK extents exist; preserved for inspection.' }
        & $diskManager -c -s 120GB -a lsilogic -t 1 $diskPath
        if ($LASTEXITCODE -ne 0) { throw 'Virtual disk creation failed; any created files are preserved.' }
        Assert-SplitVirtualDisk
    }
    if (Test-Path -LiteralPath $vmxPath) {
        Assert-ManagedVmx
        Write-Output 'Existing VMX validated; configuration not overwritten.'
    } else {
        $vmxText = [IO.File]::ReadAllText($templatePath).Replace('@@ISO_PATH@@',$isoPath.Replace('\','/'))
        if ($vmxText.Contains('@@')) { throw 'Unresolved VMX placeholder.' }
        $stream = [IO.File]::Open($vmxPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($vmxText)
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
        Assert-ManagedVmx
    }
    Write-Output "Prepared VM: $vmxPath. OS installer has not run. Use Start as a separate action."
    return
}

if ($Action -eq 'Start') {
    Assert-IsoHash $isoPath
    Assert-SplitVirtualDisk
    Assert-ManagedVmx
    & $vmrunPath -T ws start $vmxPath gui
    if ($LASTEXITCODE -ne 0) { throw 'VMware did not confirm VM startup; inspect the VMware window/log.' }
    Write-Output 'VM started in VMware GUI. EVE/Ubuntu installation remains interactive; no installation-complete claim is made.'
}
