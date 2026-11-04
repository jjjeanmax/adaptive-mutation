#!/usr/bin/env bash
# Fetch a signed, pinned backing image; this does not install or boot Lab 02 nodes.
set -euo pipefail
umask 077
[[ $# == 0 && ${EUID} == 0 ]] || { echo 'Run as root without arguments.' >&2; exit 1; }
for command in curl gpg sha256sum flock awk stat mktemp date mkdir mv chmod cat; do
  command -v "$command" >/dev/null || { echo "Required command missing: $command" >&2; exit 1; }
done
readonly ROOT=/opt/unetlab/addons/qemu/.lab02-base
readonly RELEASE=20261017
readonly SOURCE=https://cloud-images.ubuntu.com/noble/20261017
readonly IMAGE=noble-server-cloudimg-amd64.img
readonly SHA=04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94
readonly KEY=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
readonly FINAL="$ROOT/noble-server-cloudimg-amd64-$RELEASE.img"
readonly PARTIAL="$FINAL.partial"
fail() { echo "ERROR: $*; existing files retained." >&2; exit 1; }
for path in /opt /opt/unetlab /opt/unetlab/addons /opt/unetlab/addons/qemu "$ROOT"; do
  [[ ! -L "$path" ]] || fail "Symlink in destination: $path"
  [[ ! -e "$path" || -d "$path" ]] || fail "Destination ancestor is not a directory: $path"
done
mkdir -p -- "$ROOT"
shopt -s nullglob dotglob
for path in "$ROOT"/*; do
  [[ ! -L "$path" ]] || fail "Symlink in base directory: $path"
  case "${path##*/}" in
    "${FINAL##*/}"|"${PARTIAL##*/}"|download.lock)
      [[ -f "$path" && $(stat -c %h -- "$path") == 1 ]] || fail "Unexpected file type/link count: $path" ;;
    verification-20261017.*) [[ -d "$path" ]] || fail "Unexpected verification entry: $path" ;;
    *) fail "Unexpected existing entry: $path" ;;
  esac
done
exec 9>"$ROOT/download.lock"
flock -n 9 || fail 'Another base-image fetch owns the lock'
check_image() { printf '%s  %s\n' "$SHA" "$1" | sha256sum --check --status; }
if [[ -e "$FINAL" ]]; then
  check_image "$FINAL" || fail 'Existing final image has a different checksum'
fi
VERIFY=$(mktemp -d "$ROOT/verification-$RELEASE.XXXXXXXX")
readonly VERIFY
mkdir -m 700 -- "$VERIFY/gnupg"
download() {
  curl --fail --location --proto '=https' --tlsv1.2 --connect-timeout 30 \
    --retry 5 --retry-delay 5 --retry-max-time 1800 --retry-all-errors \
    --speed-limit 1024 --speed-time 120 "$@"
}
download --output "$VERIFY/SHA256SUMS" "$SOURCE/SHA256SUMS"
download --output "$VERIFY/SHA256SUMS.gpg" "$SOURCE/SHA256SUMS.gpg"
download --output "$VERIFY/ubuntu-cloud-image-key.asc" \
  "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$KEY"
gpg --homedir "$VERIFY/gnupg" --batch --import "$VERIFY/ubuntu-cloud-image-key.asc" \
  >"$VERIFY/key-import.log" 2>&1 || fail 'Ubuntu signing-key import failed'
gpg --homedir "$VERIFY/gnupg" --batch --with-colons --fingerprint --list-keys "$KEY" \
  >"$VERIFY/key-fingerprint.txt" 2>"$VERIFY/key-list.log" || fail 'Pinned signing key was not imported'
IMPORTED=$(awk -F: '$1=="fpr" {print $10; exit}' "$VERIFY/key-fingerprint.txt")
[[ "$IMPORTED" == "$KEY" ]] || fail 'Imported primary-key fingerprint differs from the pinned key'
gpg --homedir "$VERIFY/gnupg" --batch --no-auto-key-retrieve --status-fd 1 \
  --verify "$VERIFY/SHA256SUMS.gpg" "$VERIFY/SHA256SUMS" \
  >"$VERIFY/signature.status" 2>"$VERIFY/signature.log" || fail 'Release checksum signature is invalid'
awk -v key="$KEY" '$1=="[GNUPG:]" && $2=="VALIDSIG" && \
  ($12==key || (NF==11 && $3==key)) {valid=1} END {exit !valid}' \
  "$VERIFY/signature.status" || fail 'VALIDSIG does not identify the expected primary key'
RELEASE_SHA=$(awk -v name="$IMAGE" '$2==name || $2=="*"name {print $1}' "$VERIFY/SHA256SUMS")
[[ "$RELEASE_SHA" == "$SHA" ]] || fail 'Signed release checksum differs from the pinned image checksum'
if [[ ! -e "$FINAL" ]]; then
  download --continue-at - --output "$PARTIAL" "$SOURCE/$IMAGE"
  check_image "$PARTIAL" || fail 'Downloaded image checksum mismatch'
  [[ ! -e "$FINAL" && ! -L "$FINAL" ]] || fail 'Final image appeared during download'
  mv --no-clobber -- "$PARTIAL" "$FINAL"
  [[ ! -e "$PARTIAL" ]] || fail 'Final image was not published because its destination appeared'
  chmod 0444 -- "$FINAL"
fi
check_image "$FINAL" || fail 'Final image verification failed'
cat >"$VERIFY/manifest.txt" <<EOF
status=verified_base_image
image=$FINAL
url=$SOURCE/$IMAGE
release=$RELEASE
sha256=$SHA
signing_primary_fingerprint=$KEY
verified_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
signature_status=$VERIFY/signature.status
scope=Artifact verification only; no node installation or boot is asserted.
EOF
printf 'VERIFIED: %s\nMANIFEST: %s\n' "$FINAL" "$VERIFY/manifest.txt"
