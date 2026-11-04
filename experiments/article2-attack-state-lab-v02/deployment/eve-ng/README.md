# EVE-NG VM for the existing Lab 02

This is a reviewed deployment helper for Windows/VMware Workstation. It prepares
the EVE host for the existing Lab 02; it does not replace the lab, install node
images, import a topology or assert that the corporate network already runs.

The dedicated destination is `F:\Recherche\EVE-NG` on the external Kingston
XS1000. Existing documents and other folders on that drive are outside the
helper's target. No host disk is attached to the guest.

## Storage incident and verified recovery

On 2026-11-04, Windows reported actual delayed-write/data-loss errors (exFAT
event 50) affecting EVE VMDK extents and VM memory files, plus disk I/O retries
(event 153). These errors supersede the earlier clean read-only filesystem
check below. Any recurrence requires stopping VM/image writes and investigating
storage before deployment continues.

The first common-image build also failed because its libguestfs appliance had
no DHCP client; that attempt published no common image. Its partial and logs
were retained. After recovery, the official native DHCP client was installed
without other package upgrades, the appliance network check passed and a new
common image was sealed successfully.

The original VM was preserved, and all 37 VM files (about 36 GiB) were copied
to internal C: with destination hash verification. A separate working copy
passed VMware repair and disk-chain validation. It was returned to
`F:\Recherche\EVE-NG\vm-recovered-20261104T114701Z`; every returned file was
hash-verified. The guest then completed offline initramfs `fsck.ext4 -f -y`,
followed by a second boot with `fsck.ext4 -f -n`. Its filesystem is clean and
SSH, HTTPS/API and read-only MCP checks passed. See the
[sanitized recovery evidence](validation/storage-recovery-20261104.json).

The recovered VM initially used **24 GiB RAM and 12 vCPU**; the subsequent
verified restart reduced it to **16 GiB**, as described below. The separate
32 GiB Kali VM remains running. The main deployment stays on F:;
C: holds preservation/recovery copies. A 512 MiB write/flush/read probe and
monitoring during recovery found no new matching storage failures. These
checks do not establish long-term hardware reliability or recover every
previously lost write. Corporate captures have not been collected.

The local `F:\Recherche\EVE-NG\active-vm.json` selects the verified recovered
directory. The helper validates its exact four-field schema before any action:

```json
{"schema_version":1,"status":"ready","vm_directory":"vm-recovered-20261104T114701Z","memory_mb":16384}
```

`Inspect` reports the selected path; `Prepare` only validates an active recovered
VM and `Start` opens it. Invalid pointers, paths, VM settings or missing files
stop the action without selecting the old VM. The helper does not create this
pointer or infer readiness from a folder name. Without a pointer, its original
`vm/` and 32 GiB defaults remain for a fresh installation. Keep the preserved
old VM powered off.

## Observed host memory pressure and applied compact budget

The read-only capacity audit at **2026-11-04 14:23 UTC** found only
851–961 MiB available on Windows and 95% committed-memory use. The EVE guest
itself had about 20.94 GiB available, 17.42 GiB of page cache, no swap use and
zero current memory pressure. Guest availability therefore did not establish
adequate Windows headroom. See the
[sanitized measurements and selected plan](validation/host-memory-capacity-20261104.json).

The outer EVE VM now boots with **16 GiB and 12 vCPU**, with the separate Kali
VM left unchanged. Both active lab guests and then EVE were shut down cleanly;
the VMX/pointer were changed only after VMware and process checks confirmed
EVE off. The first pinned-SSH boot check reported 16,796,700,672 bytes of guest
memory. See the [resize receipt](validation/host-memory-resize-20261104.json).
The earlier audit remains a historical observation at 24 GiB.
The helper now accepts exactly 16384, 24576 or 32768 MiB in a verified pointer;
it does not edit the pointer or a running VM. Its existing path, CPU, VMX,
disk-chain and ISO checks remain required.

| Lab02 guest | Selected RAM (MiB) | vCPU |
|---|---:|---:|
| SOC | 3072 | 2 |
| MTD-CONTROLLER | 768 | 1 |
| EDGE | 2048 | 2 |
| DMZ | 1536 | 2 |
| INTERNAL | 3072 | 2 |
| USERS-QA | 1024 | 1 |
| EXT-ATTACKER | 1024 | 1 |
| Total | 12544 (12.25 GiB) | 11 |

The remaining configured 3.75 GiB must cover EVE, QEMU overhead and cache.
It is not a measured reserve under load. MTD's observed idle baseline used
about 297 MiB excluding reclaimable memory; 768 MiB leaves more room than the
initial 512 MiB proposal. No steady or peak capacity result is established for
the complete fleet, WAF workers, database, IDS or collector. Recheck Windows
commit/available memory, guest memory pressure, swap and service behavior after
the actual resize and during bounded service tests. A guest cache flush alone
does not establish that Windows has recovered the configured VM memory budget.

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
| RAM | Fresh-install default 32 GiB; recovery audit observed 24 GiB; compact plan above selects 16 GiB |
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

## Common Linux image: prerequisites and network check

[`build-common-image.sh`](build-common-image.sh) builds one offline Ubuntu common
backing image after the pinned source has been verified. It starts no Lab 02
nodes. A verified common image can be reused; an unfinished build stops the
helper for inspection rather than being overwritten or automatically deleted.

The failed build's verbose appliance log showed `dhclient` unavailable followed
by `/init: line 123: dhcpcd: command not found`. The NIC existed but stayed down,
with no IPv4 route or `/etc/resolv.conf`. A successful `libguestfs-test-tool`
run without networking does not establish that package installation can work.
The installed host `dhcpcd-base` was absent from the vendor supermin package
list, which instead names `isc-dhcp-client`. Installing a client inside the
Ubuntu source image would not repair the separate libguestfs appliance.

Before applying this prerequisite on another host, inspect native APT candidates,
repository origins and simulated changes before installing anything:

```bash
apt-cache policy isc-dhcp-client isc-dhcp-common dhcpcd-base
apt-get -s --no-install-recommends install isc-dhcp-client
```

The prospective minimal fix is the official Ubuntu Noble
[`isc-dhcp-client`](https://packages.ubuntu.com/noble/isc-dhcp-client), whose
[file list](https://packages.ubuntu.com/noble/amd64/isc-dhcp-client/filelist)
contains `/sbin/dhclient` and `dhclient-script`. Accept only the reviewed native
Ubuntu origin and an installation plan that preserves the EVE stack and host
network configuration. On this host, `isc-dhcp-client=4.4.3-P1-4ubuntu2` was
installed with the existing `locales=2.39-0ubuntu8.7` explicitly retained: one
new package, zero upgrades and zero removals. The image helper itself never
installs host packages or restarts host networking.

For a new build, the helper refuses to proceed without host `dhclient`, then
uses `mktemp -d /tmp/lab02-guestfs-cache.XXXXXX` for a fresh
`LIBGUESTFS_CACHEDIR`. This keeps appliance cache directories outside the strict
`.lab02-golden` artifact whitelist and avoids reusing the failed appliance.
The cache path is printed in `build.log`, included in a successful manifest and
retained without automatic deletion, including on failure. After host package
changes, [supermin](https://libguestfs.org/supermin.1.html#ENFORCING-AVAILABILITY-OF-PACKAGES)
must reconstruct its appliance from installed host packages; merely finding
`dhclient` on the host is a prerequisite, not proof of working appliance DHCP.

Before `--install`, the helper actually boots libguestfs with `--network` and
runs a separate `--run-command` check for a global IPv4 address, default IPv4
route, nonempty resolver configuration and resolution of `archive.ubuntu.com`.
This command runs from the offline Ubuntu root using the appliance's network;
it does not boot a deployed Lab 02 node. A failed check stops the build and
retains its partial image before any common package installation. Passing it
does not prove repository reachability, a working corporate topology or
estimator performance. The complete package transaction and sealing steps
must still succeed before publication. See the official
[network option](https://libguestfs.org/virt-customize.1.html#network) and
[cache setting](https://libguestfs.org/guestfs.3.html#guestfs_set_cachedir).

## SOC management pilot image

[`build-pilot-image.sh`](build-pilot-image.sh) is prepared for the first SOC
boot after successful common-image publication. It has completed offline image
construction on the recovered EVE host; that does not establish a running node.
It accepts the fixed role `soc` and one bare OpenSSH **public** key file:

```bash
bash build-pilot-image.sh soc /root/lab02-management.pub
```

The helper verifies both backing-image hashes and the common-image manifest,
then creates a separate `linux-lab02-soc/virtioa.qcow2` overlay with a unique
NoCloud instance ID. The `lab02` account uses public-key SSH and sudo; passwords
and root SSH are disabled. No private keys, estimator models or attack tools
are embedded. The only enabled pilot services are SSH, auditd and rsyslog.
Existing target directories and incomplete builds stop the helper rather than
being overwritten. Runtime build logs, seeds and image manifests remain on the
EVE host, outside Git.

This is a **one-NIC management pilot**: its seed matches Ethernet interface
names with `e*` and requests DHCPv4. A real management DHCP service is required;
creating an internal EVE bridge alone does not provide one. Discover the
actual EVE bridge, node interfaces and MACs before connecting or assigning
addresses. Adding data NICs requires a new explicit network profile first.
Do not attach attacker or traffic segments to Cloud0/pnet0 for package downloads.
Image preparation does not create an EVE lab, start a node, establish network
isolation or constitute a corporate capture.

### Current SOC runtime

The existing `/Lab02.unl` now runs SOC with three NICs. After the operator saved
the Ethernet count, native Chrome DevTools UI linked `e1` to MGMT and `e2` to
SOC-NET and started SOC. Pinned SSH reads confirmed `ens3`/Cloud0 at
`192.168.125.130/24`, `ens4`/MGMT at `10.10.40.20/24` and `ens5`/SOC-NET at
`10.10.50.10/24`. IPv4/IPv6 forwarding remains disabled. The existing estimator
release, SSH, auditd and rsyslog survived the restart.

This runtime migration is separate from the one-NIC pilot image seed above.
The historical `Lab02-management-stage.unl` export predates the two new links.
See the [summarized verification record](validation/soc-three-interface-20261104.json).
The guest firewall, EVE host guard, remaining role services and telemetry paths
still need deployment and verification. No corporate observations were captured.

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
