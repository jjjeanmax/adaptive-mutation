#!/usr/bin/env bash
# Explicit installation into a verified lab guest; source-only until invoked.
set -euo pipefail
umask 077
[[ $# == 3 && $EUID == 0 && $3 == --activate ]] || {
  echo 'Usage as root: install_services.sh internal|dmz /absolute/private-bundle --activate' >&2
  exit 1
}
readonly ROLE=$1 BUNDLE=$2
case "$ROLE" in internal|dmz) ;; *) echo 'Unsupported fixed role' >&2; exit 1 ;; esac
[[ $BUNDLE == /* && -d $BUNDLE && ! -L $BUNDLE && $(realpath -e "$BUNDLE") == "$BUNDLE" ]] || exit 1
[[ $(stat -c %u "$BUNDLE") == 0 && $(stat -c %a "$BUNDLE") == 700 ]] || {
  echo 'Bundle must be root-owned mode 0700' >&2; exit 1;
}
# Validate relative names and contents without printing credential-bearing files.
python3 - "$BUNDLE" "$ROLE" <<'PY'
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1]); manifest=json.loads((root/'manifest.json').read_text())
if manifest.get('schema_version')!=1 or manifest.get('status')!='private_service_role_bundle_not_deployed' or manifest.get('role')!=sys.argv[2]:
    raise SystemExit('Unexpected private bundle manifest')
expected={
 'internal': {'etc/lab02-api/server.crt','etc/lab02-api/server.key','etc/lab02-api/ca.crt',
              'opt/lab02-services/corporate_api.py','etc/systemd/system/lab02-api.service',
              'etc/systemd/system/lab02-ldap.service','etc/ldap/lab02/slapd.conf',
              'bootstrap/directory.ldif','bootstrap/database.sql','etc/bind/lab02.named.conf',
              'etc/bind/lab02.db.lab.test','etc/systemd/system/lab02-dns.service'},
 'dmz': {'etc/lab02-proxy/server.crt','etc/lab02-proxy/server.key','etc/lab02-proxy/ca.crt',
         'etc/lab02-proxy/proxy-client.pem','etc/apache2/ports.conf',
         'etc/apache2/sites-available/lab02-api.conf'}}[sys.argv[2]]
if set(manifest.get('files',{}))!=expected:
    raise SystemExit('Expected exact role file set')
for name,digest in manifest['files'].items():
    relative=pathlib.PurePosixPath(name)
    if relative.is_absolute() or '..' in relative.parts or not relative.parts or relative.parts[0] not in {'etc','opt','bootstrap'}:
        raise SystemExit('Unexpected private bundle path')
    path=root/name
    if not path.is_file() or path.is_symlink() or path.stat().st_nlink!=1 or path.resolve()!=path or root not in path.resolve().parents:
        raise SystemExit('Unexpected private bundle file')
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise SystemExit('Private bundle digest differs')
print('Private bundle files verified; contents omitted.')
PY
install_file() {
  local name=$1 mode=$2
  [[ -f "$BUNDLE/$name" && ! -e "/$name" && ! -L "/$name" ]] || {
    echo "Destination exists or source absent: /$name; retained for inspection" >&2; exit 1;
  }
  install -D -o root -g root -m "$mode" "$BUNDLE/$name" "/$name"
}
if [[ $ROLE == internal ]]; then
  [[ -x /usr/lib/postgresql/16/bin/postgres && ! -d /etc/postgresql/16/lab02 ]] || {
    echo 'Expected Ubuntu PostgreSQL 16; new lab02 cluster must be absent' >&2; exit 1;
  }
  [[ ! -e /opt/lab02-services/corporate_api.py && ! -e /var/lib/ldap/lab02 && ! -e /etc/lab02-api ]] || exit 1
  [[ ! -e /etc/systemd/system/lab02-db.service ]] || exit 1
  ip -o -4 addr show | grep -q '10.10.30.10/24' || { echo 'Verified INTERNAL address is required' >&2; exit 1; }
  for program in slapd slapadd named named-checkconf named-checkzone pg_createcluster pg_ctlcluster pg_conftool psql runuser; do
    command -v "$program" >/dev/null
  done
  /usr/bin/python3 -c 'import psycopg2,ldap3'
  getent passwd lab02api >/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin lab02api
  install -d -o lab02api -g lab02api -m 0700 /var/log/lab02-api
  install -d -o root -g lab02api -m 0750 /etc/lab02-api
  install -d -o openldap -g openldap -m 0700 /var/lib/ldap/lab02
  install -d -o root -g openldap -m 0750 /etc/ldap/lab02
  install -d -o openldap -g openldap -m 0755 /run/slapd
  for name in server.crt server.key ca.crt; do
    install -o root -g lab02api -m 0640 "$BUNDLE/etc/lab02-api/$name" "/etc/lab02-api/$name"
  done
  install_file opt/lab02-services/corporate_api.py 0644
  install_file etc/ldap/lab02/slapd.conf 0640
  chown root:openldap /etc/ldap/lab02/slapd.conf
  install_file etc/bind/lab02.named.conf 0644
  install_file etc/bind/lab02.db.lab.test 0644
  for unit in api ldap dns; do install_file "etc/systemd/system/lab02-$unit.service" 0644; done
  # A fresh MDB does not exist until slapadd; first validate configuration only.
  /usr/sbin/slapd -Tt -u -f /etc/ldap/lab02/slapd.conf
  /usr/sbin/slapadd -f /etc/ldap/lab02/slapd.conf -l "$BUNDLE/bootstrap/directory.ldif"
  chown -R openldap:openldap /var/lib/ldap/lab02
  /usr/sbin/slapd -Tt -f /etc/ldap/lab02/slapd.conf
  named-checkconf /etc/bind/lab02.named.conf
  named-checkzone lab.test /etc/bind/lab02.db.lab.test
  install -d -o postgres -g postgres -m 0755 /run/lab02-db
  pg_createcluster 16 lab02 --start-conf=manual --port=55432 -- --auth-local=peer --auth-host=reject
  pg_conftool 16 lab02 set listen_addresses ''
  pg_conftool 16 lab02 set unix_socket_directories /run/lab02-db
  cat >/etc/systemd/system/lab02-db.service <<'UNIT'
[Unit]
Description=Lab02 dedicated PostgreSQL Unix socket only
After=network.target
[Service]
Type=forking
User=postgres
Group=postgres
RuntimeDirectory=lab02-db
RuntimeDirectoryMode=0755
ExecStart=/usr/bin/pg_ctlcluster --skip-systemctl-redirect 16 lab02 start
ExecStop=/usr/bin/pg_ctlcluster --skip-systemctl-redirect 16 lab02 stop
PIDFile=/run/postgresql/16-lab02.pid
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl start lab02-db.service
  runuser -u postgres -- psql -h /run/lab02-db -p 55432 -v ON_ERROR_STOP=1 <"$BUNDLE/bootstrap/database.sql"
  systemctl enable --now lab02-db.service lab02-ldap.service lab02-dns.service lab02-api.service
  systemctl is-active lab02-db.service lab02-ldap.service lab02-dns.service lab02-api.service
else
  ip -o -4 addr show | grep -q '10.10.10.10/24' || { echo 'Verified DMZ address is required' >&2; exit 1; }
  [[ ! -e /etc/lab02-proxy && ! -e /etc/apache2/sites-available/lab02-api.conf ]] || exit 1
  [[ ! -e /var/log/apache2/lab02-waf-audit.log && ! -e /var/log/apache2/lab02-error.log ]] || exit 1
  command -v apache2ctl >/dev/null
  install -d -o root -g root -m 0700 /etc/lab02-proxy
  for name in server.crt server.key ca.crt proxy-client.pem; do
    install -o root -g root -m 0600 "$BUNDLE/etc/lab02-proxy/$name" "/etc/lab02-proxy/$name"
  done
  install_file etc/apache2/sites-available/lab02-api.conf 0644
  # Preserve the vendor ports file before replacing its wildcard HTTP listener.
  [[ -f /etc/apache2/ports.conf && ! -e /etc/apache2/ports.conf.before-lab02 ]] || exit 1
  cp -p -- /etc/apache2/ports.conf /etc/apache2/ports.conf.before-lab02
  install -o root -g root -m 0644 "$BUNDLE/etc/apache2/ports.conf" /etc/apache2/ports.conf
  a2dissite 000-default default-ssl >/dev/null
  a2enmod ssl proxy proxy_http headers security2 >/dev/null
  a2ensite lab02-api >/dev/null
  if grep -Eq '(^|[[:space:]])api-backend\.lab\.test([[:space:]]|$)' /etc/hosts; then
    [[ $(getent ahostsv4 api-backend.lab.test | awk 'NR==1 {print $1}') == 10.10.30.10 ]] || {
      echo 'Existing backend name differs from the fixed lab target; stop for inspection' >&2; exit 1;
    }
  else
    [[ ! -e /etc/hosts.before-lab02 ]] || exit 1
    cp -p -- /etc/hosts /etc/hosts.before-lab02
    printf '\n10.10.30.10 api-backend.lab.test\n' >>/etc/hosts
  fi
  [[ -f /usr/share/modsecurity-crs/owasp-crs.load ]] || {
    echo 'Expected native CRS loader is absent; stop for package inspection' >&2; exit 1;
  }
  install -o root -g adm -m 0640 /dev/null /var/log/apache2/lab02-waf-audit.log
  install -o root -g adm -m 0640 /dev/null /var/log/apache2/lab02-error.log
  apache2ctl configtest
  systemctl unmask apache2.service
  systemctl enable --now apache2.service
  systemctl is-active apache2.service
fi
echo 'Service activation completed. Verify TLS, denied paths and observation transport separately before measurement.'
