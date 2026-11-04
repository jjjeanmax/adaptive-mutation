# EVE-NG VM for the existing Lab 02

This is a reviewed deployment helper for Windows/VMware Workstation. It prepares
the EVE host for the existing Lab 02; it does not replace the lab, install node
images, import a topology or assert that the corporate network already runs.

The dedicated destination is `F:\Recherche\EVE-NG` on the external Kingston
XS1000. Existing documents and other folders on that drive are outside the
helper's target. No host disk is attached to the guest.

## Host and VM settings

Discovery on 2026-11-04 found VMware Workstation **17.6.4 build 24832109** at
`C:\Program Files (x86)\VMware\VMware Workstation` with `vmware.exe`,
`vmware-vdiskmanager.exe` and `vmrun.exe`. The host has Intel Core Ultra 9 285HX,
24 logical processors and approximately 63.4 GiB RAM. Firmware virtualization is
enabled; a Windows hypervisor was not running at inspection time.

| Setting | Planned value |
|---|---|
| EVE VM | `EVE-NG-Lab02` |
| CPU | 12 vCPU, 6 cores per virtual socket |
| RAM | 32 GiB, leaving about half the host RAM for Windows |
| Disk | 120 GiB growing SCSI VMDK, split sparse extents (`-t 1`) |
| Nested virtualization | `vhv.enable = TRUE`, virtual IOMMU enabled |
| Guest clock | Native Linux NTP; periodic VMware Tools synchronization disabled |
| Firmware | VMware BIOS; Secure Boot is not enabled |
| Guest OS family | Ubuntu 64-bit |
| Management NIC | VMXNET3, VMware NAT |
| Extra host-facing NICs | Disabled |

The 120 GiB virtual capacity is a starting allocation. Images, captures and
results must be monitored against actual free space. Split files keep sparse
growth and transport manageable on the external exFAT volume; they do not make
an unhealthy filesystem reliable.

Before collecting telemetry, compare guest UTC with the collector and verify
the actual NTP peer/offset. The initial guest clock was ahead until native NTP
completed its first synchronization; `NTPSynchronized=yes` alone is insufficient
evidence. Periodic VMware Tools synchronization is disabled to avoid competing
clock control, following the vendor's
[Linux timekeeping guidance](https://knowledge.broadcom.com/external/article/310053/timekeeping-best-practices-for-linux-gue.html).

The external physical disk reported Healthy, while the exFAT volume reported
Warning/Full RepairNeeded. A separately performed **read-only** `chkdsk F:` found
no filesystem problems and zero bad sectors. The helper preserves and prints
these status fields; `-AllowFilesystemWarning` records the operator's decision
to proceed after reviewing that check. It performs no repair or format. If a
new check reports actual filesystem errors/bad sectors, stop VM writes and
resolve storage first. Shut down the guest and VMware before unplugging F:.

## Verified installation source

The [official download page](https://www.eve-ng.net/index.php/download/) currently
lists **EVE-NG BASE/RBL Freemium 7.4.0-2**, supplied as the PRO full ISO. Free use
has edition limits; the [feature comparison](https://www.eve-ng.net/index.php/features-compare/)
lists seven simultaneously running nodes for Freemium. The initial
[seven-node pilot](TOPOLOGY.md) fits that limit by keeping separate services
inside INTERNAL and SOC. The extended topology in the build specification has
more nodes and requires a suitable edition/license. Installing the host alone
does not establish a running pilot. CE 6.2.0-4 reached end of support in June 2026.

```text
URL: https://customers.eve-ng.net/eve-pro-prod-bm-7.4.0-2-full.iso
SHA256: d87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0
```

The helper uses resumable HTTPS download to `.partial`, verifies the published
checksum and only then renames the file to `.iso`. An existing final ISO is
checked and reused, never overwritten. A failed or mismatched partial file is
retained for inspection. No credentials or fixed installation passwords are
embedded.

## Run one action at a time

From this directory, start with inspection (no writes or downloads):

```powershell
.\prepare-eve-ng.ps1 -Action Inspect
```

After reviewing the reported storage state, download the roughly 10 GB ISO:

```powershell
.\prepare-eve-ng.ps1 -Action Download -AllowFilesystemWarning
```

Rerun that same Download command to resume an interrupted `.partial` download.
An optional range downloader can use four or eight connections:

```powershell
.\download-eve-iso-parallel.ps1 -Connections 8
```

Stop the sequential transfer before switching. The range helper first checks
the server's exact byte-range response, preserves the sequential partial under
a separate name, and resumes its own parts on a later run with the same number
of connections. It publishes the final ISO only after checking its length and
SHA256. Parts and failed assemblies are retained; do not run both downloaders
at once. A local HTTP integration suite checks range validation, resume and
checksum refusal without downloading an ISO. Body reads have an explicit
120-second inactivity limit (`-ReadTimeoutSeconds`); a timed-out connection is
closed and its verified byte range resumes from the saved length.

For unattended continuation after repeated EOF/timeouts, run one bounded supervisor:

```powershell
.\continue-eve-download.ps1 -Connections 8 -MaxAttempts 12
```

It waits for an active range downloader to release its lock, then resumes the same
parts with fresh workers. Waiting does not consume an attempt. Failed transfers
retry after 15 seconds, increasing to at most 120 seconds; explicit integrity,
storage and configuration failures stop immediately. `ISO\continue-eve-download.log`
and `ISO\continue-eve-download.status.json` record attempts and the final outcome.
Only a normal return from the reviewed helper with a final ISO is reported as
`verified`; exhaustion is reported as `failed`. It does not stop existing processes,
remove parts, install EVE or boot the VM.

Monitor the eight-part transfer from the repository root (run only one monitor):

```powershell
.\.venv\Scripts\python.exe -u experiments\article2-attack-state-lab-v02\deployment\eve-ng\monitor-eve-iso.py --interval 30
```

It updates `F:\Recherche\EVE-NG\status.html`, `iso-monitor.status.json` and
`iso-monitor.history.jsonl` every 30 seconds. The HTML refreshes locally and
shows progress, per-part speeds, stalls and an approximate time based on the
slowest unfinished part. `--once` takes one sample. The monitor reads download
files without starting transfers or changing processes; it checks final size
and SHA256 independently before reporting `verified`. A verified ISO does not
mean that EVE-NG or the corporate lab is installed.

The explicit warning switch is appropriate only while the recorded read-only
storage check remains applicable. Prepare the VM independently (this can run
while the download is in progress; it cannot boot an unverified image):

```powershell
.\prepare-eve-ng.ps1 -Action Prepare -AllowFilesystemWarning
```

The helper calls VMware's native disk manager with
`-c -s 120GB -a lsilogic -t 1`, validates the descriptor/extents, and renders the
adjacent VMX template. A second Prepare run validates existing files without
replacing them. Unexpected existing settings or orphaned extents stop the run
for inspection; the helper never removes them.

The VMX includes PCI bridge 0 and PCIe root ports 4–7 for VMXNET3. Omitting the
root ports caused the observed `No PCIe slot available for Ethernet0` startup
failure; Prepare/Start now validate these definitions. Repair an older VMX only
while the VM is powered off and its tab is closed, keeping a backup and allowing
VMware to assign PCI slots again. See the vendor's
[PCIe device/bridge mapping](https://knowledge.broadcom.com/external/article/311606/mapping-pci-slot-numbers-to-guestvisible.html).

Boot is a separate, visible action after storage and VM preparation are checked:

```powershell
.\prepare-eve-ng.ps1 -Action Start -AllowFilesystemWarning
```

The VMware window must show the EVE/Ubuntu installer. Complete the interactive
installation according to the [official VM installation guide](https://www.eve-ng.net/index.php/documentation/installation/virtual-machine-install/)
and its current PRO cookbook. Choose the EVE server installation, configure
management connectivity/DNS and install onto the **120 GiB virtual disk**.
Do not assume unattended installation options. Installer screens, first-boot
credentials and edition activation must be verified in the actual VM. After
installation, detach the virtual ISO in VMware settings before normal boot.

The [current Professional cookbook](https://www.eve-ng.net/index.php/documentation/professional-cookbook/)
is linked from the official VM installation guide. Use its Workstation section
for this PRO/Freemium installer.

## Keep the lab inside EVE

NAT supplies EVE host management and installation downloads. Create the Lab 02
EXT, DMZ, USERS, SERVERS, MANAGEMENT and SOC segments as **internal EVE bridge
networks**. Do not attach attack/data-plane nodes to `Cloud0/pnet0`, VMware NAT
or the physical LAN. Add management reachability only to designated management
roles after checking firewall boundaries. NAT by itself does not isolate lab
nodes that are deliberately connected to EVE's management cloud.

Once EVE is installed, check `/dev/kvm` and nested virtualization, enumerate the
actual QEMU/Docker images/templates, import or build the existing topology from
[`EVE_NG_BUILD_SPEC.md`](../../EVE_NG_BUILD_SPEC.md), then export its real `.unl`.
Verify interfaces, routing, SPAN/TAP and telemetry delivery before collecting
new evidence for Article 2. Ground truth stays separate from evaluator input.
