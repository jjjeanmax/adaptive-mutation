#!/usr/bin/env bash
# Prepare packages and static interfaces offline; business daemons remain masked.
set -euo pipefail
umask 077
[[ $EUID == 0 && ( $# == 3 || ( $# == 4 && ${4:-} == v3 ) ) ]] || { echo "Usage (as root): $0 ROLE /absolute/key.pub /absolute/network.json [v3]" >&2; exit 1; }
readonly ROLE=$1 PUBKEY=$2 NETWORK=$3 REVISION=${4:-} PROFILE=lab02-role-packages-network-v3
case "$ROLE" in attacker|users|edge|dmz|internal|mtd) ;; *) echo 'Unsupported fixed role.' >&2; exit 1 ;; esac
readonly QEMU_ROOT=/opt/unetlab/addons/qemu
readonly GOLDEN="$QEMU_ROOT/.lab02-golden" COMMON="$QEMU_ROOT/.lab02-golden/common.qcow2"
readonly BASE="$QEMU_ROOT/.lab02-base/noble-server-cloudimg-amd64-20261017.img"
readonly SOURCE_SHA=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
readonly QEMU_IMG=/opt/qemu-9.2.2/bin/qemu-img
readonly TARGET="$QEMU_ROOT/linux-lab02-$ROLE${REVISION:+-$REVISION}" LOCK="$QEMU_ROOT/.lab02-build-$ROLE${REVISION:+-$REVISION}.lock"
readonly GLOBAL_LOCK="$QEMU_ROOT/.lab02-build-roles.lock"
readonly PARTIAL="$TARGET/virtioa.qcow2.partial" FINAL="$TARGET/virtioa.qcow2"
readonly SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd -P)
readonly CONFIG_HELPER="$SCRIPT_DIR/role_image_config.py"
fail() { echo "ERROR: $*; existing files retained." >&2; exit 1; }
for command in python3 guestfish virt-customize virt-sysprep virt-cat sha256sum ssh-keygen flock stat realpath mkdir mktemp mv chmod tee date cat tr awk df head; do
  command -v "$command" >/dev/null || fail "Required command missing: $command"
done
[[ -x "$QEMU_IMG" ]] || fail 'Reviewed qemu-img is absent'
for path in /opt /opt/unetlab /opt/unetlab/addons "$QEMU_ROOT" "$GOLDEN" \
  "$QEMU_ROOT/.lab02-base" "$BASE" "$COMMON" "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256" "$TARGET" "$LOCK" "$GLOBAL_LOCK"; do
  [[ ! -L "$path" ]] || fail "Symlink in image paths: $path"
done
for path in "$BASE" "$COMMON" "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256" "$CONFIG_HELPER" "$PUBKEY" "$NETWORK"; do
  [[ "$path" == /* && -f "$path" && ! -L "$path" && $(stat -c %h -- "$path") == 1 ]] || fail "Missing/nonregular/linked input: $path"
  [[ $(realpath -e -- "$path") == "$path" ]] || fail "Noncanonical or symlinked input path: $path"
done
[[ $(stat -c %a -- "$COMMON") == 444 && $(stat -c %a -- "$BASE") == 444 ]] || fail 'Backing images must be sealed 0444'
[[ $(stat -c %s -- "$PUBKEY") -le 16384 && $(stat -c %s -- "$NETWORK") -le 65536 ]] || fail 'Public key or network plan exceeds limit'
ssh-keygen -l -E sha256 -f "$PUBKEY" >/dev/null || fail 'Operator public key is invalid'
if [[ "$ROLE" != mtd ]]; then
  command -v dhclient >/dev/null || fail 'Host dhclient is missing; review native isc-dhcp-client first'
fi
COMMON_SHA=$(python3 "$CONFIG_HELPER" common "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256")
readonly COMMON_SHA
printf '%s  %s\n' "$COMMON_SHA" "$COMMON" | sha256sum --check --status || fail 'Common image hash differs'
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Canonical source hash differs'
for path in "$LOCK" "$GLOBAL_LOCK"; do
  if [[ -e "$path" ]]; then
    [[ -f "$path" && ! -L "$path" && ! -s "$path" && $(stat -c %h -- "$path") == 1 ]] || fail 'Unexpected role build lock'
  fi
done
exec 8>"$GLOBAL_LOCK"
flock -n 8 || fail 'Another role image is being built; serialize storage work'
exec 9>"$LOCK"
flock -n 9 || fail 'Another build owns this role lock'
[[ ! -e "$TARGET" && ! -L "$TARGET" ]] || fail 'Role destination exists; inspect it before any replacement'
[[ $(df -Pk -- "$QEMU_ROOT" | awk 'NR==2 {print $4}') -ge 20971520 ]] || fail 'Need at least 20 GiB free'
mkdir -m 700 -- "$TARGET"
exec > >(tee -a "$TARGET/build.log") 2>&1
trap 'code=$?; echo "Role build stopped (exit $code); partial and evidence retained." >&2; exit "$code"' ERR
python3 "$CONFIG_HELPER" prepare "$ROLE" "$NETWORK" "$PUBKEY" "$TARGET/seed"
PACKAGES=$(cat "$TARGET/seed/packages.txt")
readonly PACKAGES
export LIBGUESTFS_BACKEND=direct
LIBGUESTFS_CACHEDIR=$(mktemp -d /tmp/lab02-role-guestfs.XXXXXX)
export LIBGUESTFS_CACHEDIR
printf 'Appliance cache retained: %s\n' "$LIBGUESTFS_CACHEDIR"
"$QEMU_IMG" info --backing-chain --output=json "$COMMON" >"$TARGET/common-chain.json"
python3 - "$TARGET/common-chain.json" "$COMMON" "$BASE" <<'PY'
import json,sys
chain=json.load(open(sys.argv[1]))
if len(chain)!=2 or [p.get("filename") for p in chain]!=sys.argv[2:]:
    raise SystemExit("Unexpected immutable backing chain")
if any(p.get("format")!="qcow2" for p in chain) or chain[0].get("virtual-size")!=12*1024**3:
    raise SystemExit("Expected a 12 GiB qcow2 common image")
PY
"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$COMMON" -o compat=1.1 "$PARTIAL" 12G
# Extending qcow2 does not extend Noble's ~2.5 GiB root filesystem. Only the
# new unbooted overlay is writable; the pinned base/common remain sealed.
python3 "$CONFIG_HELPER" root-layout "$PARTIAL" "$TARGET/root-before.json"
ROOT_END_SECTOR=$(python3 "$CONFIG_HELPER" root-plan "$TARGET/root-before.json")
readonly ROOT_END_SECTOR
guestfish --format=qcow2 -a "$PARTIAL" run : part-expand-gpt /dev/sda : \
  part-resize /dev/sda 1 "$ROOT_END_SECTOR" : e2fsck-f /dev/sda1 : resize2fs /dev/sda1 \
  >"$TARGET/root-grow.log" 2>&1
python3 "$CONFIG_HELPER" root-layout "$PARTIAL" "$TARGET/root-after.json"
python3 "$CONFIG_HELPER" root-verify "$TARGET/root-before.json" "$TARGET/root-after.json"
# Pre-mask package services so the role never boots unreviewed default listeners.
virt-customize --no-network --format qcow2 -a "$PARTIAL" --mkdir /etc/lab02 \
  --upload "$TARGET/seed/masked-units.txt:/etc/lab02/masked-units.txt" \
  --run-command 'set -eu; while IFS= read -r unit; do systemctl mask --force "$unit"; done </etc/lab02/masked-units.txt' \
  --run-command 'set -eu; printf "slapd slapd/no_configuration boolean true\n" | debconf-set-selections'
if [[ -n "$PACKAGES" ]]; then
  SPACE_PACKAGES=$(tr ',' ' ' <"$TARGET/seed/packages.txt")
  virt-customize --network --format qcow2 -a "$PARTIAL" \
    --run-command 'ip -o -4 addr show scope global | grep -q "inet " && ip -4 route show default | grep -q "^default " && test -s /etc/resolv.conf && getent ahostsv4 archive.ubuntu.com >/dev/null' \
    --run-command "LC_ALL=C apt-get update && LC_ALL=C apt-get -s --no-remove --no-install-recommends install $SPACE_PACKAGES > /var/log/lab02-role-apt-plan.log && LC_ALL=C apt-cache policy $SPACE_PACKAGES > /var/log/lab02-role-apt-policy.log" \
    --install "$PACKAGES"
  virt-cat --format=qcow2 -a "$PARTIAL" /var/log/lab02-role-apt-plan.log >"$TARGET/apt-plan.txt"
  virt-cat --format=qcow2 -a "$PARTIAL" /var/log/lab02-role-apt-policy.log >"$TARGET/apt-policy.txt"
fi
virt-sysprep --format qcow2 -a "$PARTIAL" --operations customize,machine-id,ssh-hostkeys \
  --run-command 'cloud-init clean --logs --seed'
virt-customize --no-network --format qcow2 -a "$PARTIAL" \
  --mkdir /var/lib/cloud/seed/nocloud --mkdir /etc/ssh/sshd_config.d \
  --mkdir /etc/systemd/system/ssh.service.d --mkdir /etc/systemd/system/serial-getty@ttyS0.service.d \
  --upload "$TARGET/seed/user-data:/var/lib/cloud/seed/nocloud/user-data" \
  --upload "$TARGET/seed/meta-data:/var/lib/cloud/seed/nocloud/meta-data" \
  --upload "$TARGET/seed/network-config:/var/lib/cloud/seed/nocloud/network-config" \
  --upload "$TARGET/seed/datasource.cfg:/etc/cloud/cloud.cfg.d/99-lab02-nocloud.cfg" \
  --upload "$TARGET/seed/ssh-auth.conf:/etc/ssh/sshd_config.d/00-lab02-auth.conf" \
  --upload "$TARGET/seed/ssh-management.conf:/etc/systemd/system/ssh.service.d/10-lab02-management.conf" \
  --upload "$TARGET/seed/serial-console.conf:/etc/systemd/system/serial-getty@ttyS0.service.d/99-lab02-console.conf" \
  --upload "$TARGET/seed/role-sysctl.conf:/etc/sysctl.d/99-lab02-role.conf" \
  --upload "$TARGET/seed/configuration.json:/etc/lab02/configured-network.json" \
  --upload "$TARGET/seed/operator-mode.txt:/etc/lab02/operator-mode.txt" \
  --run-command 'set -eu; while IFS= read -r unit; do systemctl mask --force "$unit"; done </etc/lab02/masked-units.txt; systemctl enable auditd.service rsyslog.service; if test "$(cat /etc/lab02/operator-mode.txt)" = serial; then systemctl enable serial-getty@ttyS0.service; else systemctl enable ssh.service; fi; chmod 0600 /var/lib/cloud/seed/nocloud/*; dpkg-query -W > /var/log/lab02-role-packages.tsv'
SSH_DEPENDENCY_REPAIR=not_applicable_actor_ssh_masked
if [[ "$ROLE" != attacker && "$ROLE" != users ]]; then
  virt-customize --no-network --format qcow2 -a "$PARTIAL" \
    --upload "$TARGET/seed/managed-ssh-dependency-fix.py:/etc/lab02/managed-ssh-dependency-fix.py" \
    --run-command 'python3 /etc/lab02/managed-ssh-dependency-fix.py'
  virt-cat --format=qcow2 -a "$PARTIAL" /etc/lab02/ssh-socket-dependency-repair.json \
    >"$TARGET/ssh-socket-dependency-repair.json"
  SSH_DEPENDENCY_REPAIR="$TARGET/ssh-socket-dependency-repair.json"
fi
readonly SSH_DEPENDENCY_REPAIR
# Clear clone identity after customization without deleting the newly written seed.
virt-sysprep --format qcow2 -a "$PARTIAL" --operations machine-id,ssh-hostkeys
virt-cat --format=qcow2 -a "$PARTIAL" /var/log/lab02-role-packages.tsv >"$TARGET/packages.tsv"
"$QEMU_IMG" check --output=json "$PARTIAL" >"$TARGET/image-check.json"
"$QEMU_IMG" info --backing-chain --output=json "$PARTIAL" >"$TARGET/image-chain.json"
printf '%s  %s\n' "$COMMON_SHA" "$COMMON" | sha256sum --check --status || fail 'Common image changed during customization'
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Canonical source changed during customization'
IMAGE_SHA=$(sha256sum -- "$PARTIAL" | awk '{print $1}')
printf '%s  virtioa.qcow2\n' "$IMAGE_SHA" >"$TARGET/image.sha256"
cat >"$TARGET/manifest.txt" <<EOF
status=verified_offline_role_packages_network_image
profile=$PROFILE
role=$ROLE
image_revision=${REVISION:-canonical}
image=$FINAL
image_sha256=$IMAGE_SHA
common=$COMMON
common_sha256=$COMMON_SHA
source_sha256=$SOURCE_SHA
package_requests=$PACKAGES
package_versions=$TARGET/packages.tsv
configured_network=$TARGET/seed/configuration.json
operator_mode=$TARGET/seed/operator-mode.txt
masked_services=$TARGET/seed/masked-units.txt
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
builder_sha256=$(sha256sum -- "$0" | awk '{print $1}')
config_helper_sha256=$(sha256sum -- "$CONFIG_HELPER" | awk '{print $1}')
libguestfs_cachedir=$LIBGUESTFS_CACHEDIR
root_capacity_before=$TARGET/root-before.json
root_capacity_after=$TARGET/root-after.json
root_growth=Offline GPT/root-partition/ext4 expansion on the new overlay only; verified before package installation.
ssh_socket_dependency_repair=$SSH_DEPENDENCY_REPAIR
scope=Packages and configured static interfaces only; business services masked, forwarding off, actual MACs/boot/isolation/telemetry not verified.
EOF
[[ ! -e "$FINAL" && ! -L "$FINAL" ]] || fail 'Final image appeared unexpectedly'
mv --no-clobber -- "$PARTIAL" "$FINAL"
[[ ! -e "$PARTIAL" ]] || fail 'Publication blocked; partial retained'
chmod 0444 -- "$FINAL"
printf '%s  %s\n' "$IMAGE_SHA" "$FINAL" | sha256sum --check --status
printf 'VERIFIED OFFLINE ROLE PACKAGES/NETWORK: %s\nMANIFEST: %s\n' "$FINAL" "$TARGET/manifest.txt"
