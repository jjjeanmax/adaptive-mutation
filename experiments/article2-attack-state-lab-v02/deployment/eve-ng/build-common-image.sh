#!/usr/bin/env bash
# Build an offline common backing image; no Lab02 node or role is started here.
set -euo pipefail
umask 077
[[ $# == 0 && ${EUID} == 0 ]] || { echo 'Run as root without arguments.' >&2; exit 1; }
export LIBGUESTFS_BACKEND=direct
readonly ROOT=/opt/unetlab/addons/qemu/.lab02-golden
readonly BASE=/opt/unetlab/addons/qemu/.lab02-base/noble-server-cloudimg-amd64-20261017.img
readonly SOURCE_SHA=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
readonly QEMU_IMG=/opt/qemu-9.2.2/bin/qemu-img
readonly PROFILE=lab02-common-noble-v1
readonly PACKAGES=auditd,audispd-plugins,rsyslog,openssh-server,python3,python3-venv,python3-pip,curl,jq,nftables,iptables,tcpdump,iproute2,iputils-ping,ca-certificates
readonly FINAL="$ROOT/common.qcow2" PARTIAL="$ROOT/common.qcow2.partial"
fail() { echo "ERROR: $*; existing files retained." >&2; exit 1; }
for command in virt-customize virt-sysprep virt-cat sha256sum flock awk stat df tee date mkdir mktemp mv chmod cat grep head; do
  command -v "$command" >/dev/null || fail "Required command missing: $command"
done
[[ -x "$QEMU_IMG" ]] || fail "Reviewed qemu-img is missing: $QEMU_IMG"
for path in /opt /opt/unetlab /opt/unetlab/addons /opt/unetlab/addons/qemu \
  /opt/unetlab/addons/qemu/.lab02-base "$BASE" "$ROOT"; do
  [[ ! -L "$path" ]] || fail "Symlink in image paths: $path"
done
[[ -f "$BASE" && $(stat -c %h -- "$BASE") == 1 ]] || fail 'Verified source is absent or has unexpected links'
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Source image checksum mismatch'
[[ ! -e "$ROOT" || -d "$ROOT" ]] || fail 'Golden destination is not a directory'
mkdir -p -- "$ROOT"
shopt -s nullglob dotglob
for path in "$ROOT"/*; do
  [[ -f "$path" && ! -L "$path" && $(stat -c %h -- "$path") == 1 ]] || fail "Unexpected file type/link: $path"
  case "${path##*/}" in
    build.lock|build.log|common.qcow2|common.qcow2.partial|common.sha256|source.sha256|source.qemu.json|common.qemu.json|common.check.json|packages.tsv|manifest.txt) ;;
    *) fail "Unexpected existing entry: $path" ;;
  esac
done
[[ ! -s "$ROOT/build.lock" ]] || fail 'Existing build lock is not an empty owned lock file'
exec 9>"$ROOT/build.lock"
flock -n 9 || fail 'Another common-image build owns the lock'
if [[ -e "$FINAL" ]]; then
  [[ ! -e "$PARTIAL" && -f "$ROOT/common.sha256" && -f "$ROOT/manifest.txt" ]] || fail 'Incomplete or mixed build artifacts'
  for report in source.sha256 source.qemu.json common.qemu.json common.check.json packages.tsv manifest.txt common.sha256; do
    [[ -s "$ROOT/$report" ]] || fail "Existing common evidence is missing or empty: $report"
  done
  grep -Fxq "profile=$PROFILE" "$ROOT/manifest.txt" || fail 'Existing common image has a different build profile'
  grep -Fxq "source_sha256=$SOURCE_SHA" "$ROOT/manifest.txt" || fail 'Existing common image has a different source'
  grep -Fxq "packages=$PACKAGES" "$ROOT/manifest.txt" || fail 'Existing common package set differs'
  EXPECTED=$(awk 'NF==2 && $2=="common.qcow2" {print $1}' "$ROOT/common.sha256")
  [[ "$EXPECTED" =~ ^[a-f0-9]{64}$ ]] || fail 'Existing common checksum record is invalid'
  printf '%s  %s\n' "$EXPECTED" "$FINAL" | sha256sum --check --status || fail 'Existing common checksum mismatch'
  chmod 0444 -- "$FINAL"
  printf 'VERIFIED COMMON REUSED: %s\n' "$FINAL"
  exit 0
fi
for path in "$ROOT"/*; do
  [[ "${path##*/}" == build.lock ]] || fail 'An unfinished build exists; inspect retained artifacts before any rebuild'
done
command -v dhclient >/dev/null || fail 'Host dhclient is missing: review official Ubuntu isc-dhcp-client; vendor supermin requires it, dhcpcd-base alone is insufficient'
[[ $(df -Pk -- "$ROOT" | awk 'NR==2 {print $4}') -ge 20971520 ]] || fail 'Need at least 20 GiB free for image and appliance scratch'
exec > >(tee -a "$ROOT/build.log") 2>&1
trap 'code=$?; echo "Build stopped (exit $code); partial image and evidence retained." >&2; exit "$code"' ERR
LIBGUESTFS_CACHEDIR=$(mktemp -d /tmp/lab02-guestfs-cache.XXXXXX)
export LIBGUESTFS_CACHEDIR
printf 'Appliance cache retained for inspection: %s\n' "$LIBGUESTFS_CACHEDIR"
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" >"$ROOT/source.sha256"
"$QEMU_IMG" info --output=json "$BASE" >"$ROOT/source.qemu.json"
"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$BASE" -o compat=1.1 "$PARTIAL" 12G
printf 'Checking appliance-provided IPv4, default route and Ubuntu DNS before package installation.\n'
virt-customize --network --format qcow2 -a "$PARTIAL" --run-command \
  'ip -o -4 addr show scope global | grep -q "inet " && ip -4 route show default | grep -q "^default " && test -s /etc/resolv.conf && getent ahostsv4 archive.ubuntu.com >/dev/null'
virt-customize --network --format qcow2 -a "$PARTIAL" --install "$PACKAGES" \
  --run-command 'dpkg-query -W > /var/log/lab02-common-packages.tsv'
virt-cat --format=qcow2 -a "$PARTIAL" /var/log/lab02-common-packages.tsv >"$ROOT/packages.tsv"
virt-sysprep --format qcow2 -a "$PARTIAL" --operations customize,machine-id,ssh-hostkeys \
  --run-command 'cloud-init clean --logs --seed'
"$QEMU_IMG" check --output=json "$PARTIAL" >"$ROOT/common.check.json"
"$QEMU_IMG" info --output=json "$PARTIAL" >"$ROOT/common.qemu.json"
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Source changed during the offline build'
COMMON_SHA=$(sha256sum -- "$PARTIAL" | awk '{print $1}')
printf '%s  common.qcow2\n' "$COMMON_SHA" >"$ROOT/common.sha256"
cat >"$ROOT/manifest.txt" <<EOF
status=verified_common_offline_image
profile=$PROFILE
source=$BASE
source_sha256=$SOURCE_SHA
common=$FINAL
common_sha256=$COMMON_SHA
packages=$PACKAGES
package_versions=$ROOT/packages.tsv
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
builder_sha256=$(sha256sum -- "$0" | awk '{print $1}')
qemu_img_version=$("$QEMU_IMG" --version | head -n 1)
virt_customize_version=$(virt-customize --version)
virt_sysprep_version=$(virt-sysprep --version)
libguestfs_cachedir=$LIBGUESTFS_CACHEDIR
seal=machine-id,ssh-hostkeys,cloud-init-clean-logs-seed
qemu_info_stage=Offline partial image immediately before publication.
scope=Common packages only; no credentials, role seed, node boot or experiment result.
EOF
[[ ! -e "$FINAL" && ! -L "$FINAL" ]] || fail 'Final image appeared during build'
mv --no-clobber -- "$PARTIAL" "$FINAL"
[[ ! -e "$PARTIAL" ]] || fail 'Final image was not published because its destination appeared'
chmod 0444 -- "$FINAL"
printf '%s  %s\n' "$COMMON_SHA" "$FINAL" | sha256sum --check --status
printf 'VERIFIED COMMON: %s\nMANIFEST: %s\n' "$FINAL" "$ROOT/manifest.txt"
