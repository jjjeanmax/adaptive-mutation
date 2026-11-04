#!/usr/bin/env bash
# Offline SOC management pilot only: one Ethernet NIC, DHCPv4, public-key SSH.
# Adding data NICs or role services requires a separately reviewed network/service profile.
set -euo pipefail
umask 077
[[ $# == 2 && ${EUID} == 0 ]] || { echo "Usage (as root): $0 soc /path/to/key.pub" >&2; exit 1; }
[[ $1 == soc ]] || { echo 'Only the reviewed SOC pilot role is supported.' >&2; exit 1; }
readonly ROLE=$1 PUBKEY=$2 PROFILE=lab02-soc-management-pilot-v1
readonly QEMU_ROOT=/opt/unetlab/addons/qemu
readonly GOLDEN="$QEMU_ROOT/.lab02-golden" COMMON="$QEMU_ROOT/.lab02-golden/common.qcow2"
readonly BASE="$QEMU_ROOT/.lab02-base/noble-server-cloudimg-amd64-20261017.img"
readonly SOURCE_SHA=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
readonly QEMU_IMG=/opt/qemu-9.2.2/bin/qemu-img
readonly TARGET="$QEMU_ROOT/linux-lab02-$ROLE" NODE_HOSTNAME=SOC-LAB02
readonly FINAL="$TARGET/virtioa.qcow2" PARTIAL="$TARGET/virtioa.qcow2.partial"
readonly LOCK="$QEMU_ROOT/.lab02-build-$ROLE.lock"
fail() { echo "ERROR: $*; existing files retained." >&2; exit 1; }
for command in python3 virt-customize sha256sum ssh-keygen flock stat mkdir mv chmod tee date cat; do
  command -v "$command" >/dev/null || fail "Required command missing: $command"
done
[[ -x "$QEMU_IMG" ]] || fail 'Reviewed qemu-img is missing'
for path in /opt /opt/unetlab /opt/unetlab/addons "$QEMU_ROOT" "$GOLDEN" \
  "$QEMU_ROOT/.lab02-base" "$BASE" "$COMMON" "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256" "$TARGET" "$LOCK"; do
  [[ ! -L "$path" ]] || fail "Symlink in image paths: $path"
done
for path in "$BASE" "$COMMON" "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256"; do
  [[ -f "$path" && $(stat -c %h -- "$path") == 1 ]] || fail "Missing/unexpected source file: $path"
done
[[ $(stat -c %a -- "$COMMON") == 444 ]] || fail 'Common image must be sealed read-only (0444)'
[[ -f "$PUBKEY" && ! -L "$PUBKEY" && $(stat -c %s -- "$PUBKEY") -le 16384 ]] || fail 'Expected a public-key file, at most 16 KiB'
ssh-keygen -l -E sha256 -f "$PUBKEY" >/dev/null || fail 'SSH public key is invalid'
COMMON_SHA=$(python3 - "$GOLDEN/manifest.txt" "$GOLDEN/common.sha256" "$COMMON" "$BASE" "$SOURCE_SHA" <<'PY'
import pathlib, re, sys
manifest, checksum, common, base, source_sha = sys.argv[1:]
fields = {}
for line in pathlib.Path(manifest).read_text().splitlines():
    key, separator, value = line.partition("=")
    if not separator or key in fields:
        raise SystemExit("Malformed or duplicate common manifest field")
    fields[key] = value
expected = {"status": "verified_common_offline_image", "profile": "lab02-common-noble-v1",
            "common": common, "source": base, "source_sha256": source_sha}
if any(fields.get(key) != value for key, value in expected.items()):
    raise SystemExit("Common manifest contract differs")
sha = fields.get("common_sha256", "")
if not re.fullmatch(r"[a-f0-9]{64}", sha) or pathlib.Path(checksum).read_text().strip() != sha + "  common.qcow2":
    raise SystemExit("Common checksum evidence differs")
print(sha)
PY
)
readonly COMMON_SHA
printf '%s  %s\n' "$COMMON_SHA" "$COMMON" | sha256sum --check --status || fail 'Common image checksum mismatch'
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Canonical backing-image checksum mismatch'
if [[ -e "$LOCK" ]]; then
  [[ -f "$LOCK" && ! -s "$LOCK" && $(stat -c %h -- "$LOCK") == 1 ]] || fail 'Unexpected role build lock'
fi
exec 9>"$LOCK"
flock -n 9 || fail 'Another SOC pilot build owns the lock'
[[ ! -e "$TARGET" && ! -L "$TARGET" ]] || fail 'Pilot destination already exists; inspect retained build before any replacement'
mkdir -m 700 -- "$TARGET"
exec > >(tee -a "$TARGET/build.log") 2>&1
trap 'code=$?; echo "Pilot build stopped (exit $code); partial image and metadata retained." >&2; exit "$code"' ERR
export LIBGUESTFS_BACKEND=direct
"$QEMU_IMG" info --backing-chain --output=json "$COMMON" >"$TARGET/common-chain.json"
python3 - "$TARGET/common-chain.json" "$COMMON" "$BASE" <<'PY'
import json, sys
chain = json.load(open(sys.argv[1]))
if len(chain) != 2 or chain[0].get("filename") != sys.argv[2] or chain[1].get("filename") != sys.argv[3]:
    raise SystemExit("Unexpected common backing chain")
if any(item.get("format") != "qcow2" for item in chain) or chain[0].get("virtual-size") != 12 * 1024**3:
    raise SystemExit("Expected a 12 GiB qcow2 common image")
PY
mkdir -m 700 -- "$TARGET/seed"
python3 - "$TARGET/seed" "$PUBKEY" "$NODE_HOSTNAME" "$PROFILE" <<'PY'
import hashlib, json, pathlib, re, sys, uuid
seed, public_key, hostname, profile = sys.argv[1:]
root = pathlib.Path(seed)
lines = pathlib.Path(public_key).read_text().splitlines()
if len(lines) != 1:
    raise SystemExit("Expected exactly one public SSH key")
parts = lines[0].split()
if len(parts) < 2 or not re.fullmatch(r"ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)", parts[0]) or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", parts[1]):
    raise SystemExit("Only a bare OpenSSH public key is accepted; no options or private keys")
key = " ".join(parts[:2])
user_data = {"hostname": hostname, "manage_etc_hosts": True, "preserve_hostname": False,
             "disable_root": True, "ssh_pwauth": False, "ssh_deletekeys": True,
             "package_update": False, "package_upgrade": False,
             "users": [{"name": "lab02", "shell": "/bin/bash", "groups": ["adm", "sudo"],
                        "lock_passwd": True, "sudo": ["ALL=(ALL) NOPASSWD:ALL"], "ssh_authorized_keys": [key]}]}
network = {"version": 2, "renderer": "networkd", "ethernets": {"pilot-management": {
    "match": {"name": "e*"}, "dhcp4": True, "dhcp6": False, "accept-ra": False, "optional": True}}}
meta = {"instance-id": "lab02-soc-" + str(uuid.uuid4()), "local-hostname": hostname}
(root / "user-data").write_text("#cloud-config\n" + json.dumps(user_data, indent=2) + "\n")
(root / "meta-data").write_text(json.dumps(meta, indent=2) + "\n")
(root / "network-config").write_text(json.dumps(network, indent=2) + "\n")
(root / "datasource.cfg").write_text("datasource_list: [NoCloud, None]\n")
(root / "ssh-auth.conf").write_text("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\nUsePAM yes\nAllowUsers lab02\n")
(root / "pilot-sysctl.conf").write_text("net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n")
(root / "identity.json").write_text(json.dumps({**meta, "profile": profile,
    "public_key_sha256": hashlib.sha256(key.encode()).hexdigest()}, indent=2) + "\n")
PY
ssh-keygen -l -E sha256 -f "$PUBKEY" >"$TARGET/ssh-public-fingerprint.txt"
"$QEMU_IMG" create -f qcow2 -F qcow2 -b "$COMMON" -o compat=1.1 "$PARTIAL" 12G
virt-customize --no-network --format qcow2 -a "$PARTIAL" \
  --run-command 'test -x /usr/bin/sudo && test -x /usr/sbin/sshd && test -x /usr/sbin/auditd && test -x /usr/sbin/rsyslogd && test -x /usr/bin/cloud-init' \
  --mkdir /var/lib/cloud/seed/nocloud \
  --upload "$TARGET/seed/user-data:/var/lib/cloud/seed/nocloud/user-data" \
  --upload "$TARGET/seed/meta-data:/var/lib/cloud/seed/nocloud/meta-data" \
  --upload "$TARGET/seed/network-config:/var/lib/cloud/seed/nocloud/network-config" \
  --upload "$TARGET/seed/datasource.cfg:/etc/cloud/cloud.cfg.d/99-lab02-nocloud.cfg" \
  --upload "$TARGET/seed/ssh-auth.conf:/etc/ssh/sshd_config.d/00-lab02-auth.conf" \
  --upload "$TARGET/seed/pilot-sysctl.conf:/etc/sysctl.d/99-lab02-pilot.conf" \
  --run-command 'chmod 0600 /var/lib/cloud/seed/nocloud/*; chmod 0644 /etc/cloud/cloud.cfg.d/99-lab02-nocloud.cfg /etc/ssh/sshd_config.d/00-lab02-auth.conf /etc/sysctl.d/99-lab02-pilot.conf; systemctl enable ssh.service auditd.service rsyslog.service'
"$QEMU_IMG" check --output=json "$PARTIAL" >"$TARGET/image-check.json"
"$QEMU_IMG" info --backing-chain --output=json "$PARTIAL" >"$TARGET/image-chain.json"
printf '%s  %s\n' "$COMMON_SHA" "$COMMON" | sha256sum --check --status || fail 'Common image changed during pilot customization'
printf '%s  %s\n' "$SOURCE_SHA" "$BASE" | sha256sum --check --status || fail 'Canonical source changed during pilot customization'
IMAGE_SHA=$(sha256sum -- "$PARTIAL"); IMAGE_SHA=${IMAGE_SHA%% *}
BUILDER_SHA=$(sha256sum -- "$0"); BUILDER_SHA=${BUILDER_SHA%% *}
printf '%s  virtioa.qcow2\n' "$IMAGE_SHA" >"$TARGET/image.sha256"
cat >"$TARGET/manifest.txt" <<EOF
status=verified_offline_pilot_image
profile=$PROFILE
role=$ROLE
hostname=$NODE_HOSTNAME
image=$FINAL
image_sha256=$IMAGE_SHA
common=$COMMON
common_sha256=$COMMON_SHA
source_sha256=$SOURCE_SHA
network=Exactly one Ethernet NIC; DHCPv4 match e*; no data interfaces configured.
identity=$TARGET/seed/identity.json
services=SSH,auditd,rsyslog only; no SOC estimator or attack workload installed.
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
builder_sha256=$BUILDER_SHA
scope=Offline preparation only; no VM boot, reachability, topology or experiment is asserted.
EOF
[[ ! -e "$FINAL" && ! -L "$FINAL" ]] || fail 'Final pilot image appeared during build'
mv --no-clobber -- "$PARTIAL" "$FINAL"
[[ ! -e "$PARTIAL" ]] || fail 'Pilot image publication was blocked; files preserved'
chmod 0444 -- "$FINAL"
printf 'VERIFIED OFFLINE PILOT: %s\nMANIFEST: %s\n' "$FINAL" "$TARGET/manifest.txt"
