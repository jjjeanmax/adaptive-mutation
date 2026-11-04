"""Render private target-service files; never activate daemons or contact a VM."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets


def ssha(password):
    salt = secrets.token_bytes(16)
    return "{SSHA}" + base64.b64encode(hashlib.sha1(password.encode() + salt).digest() + salt).decode()


def private_destination(path):
    path = Path(path)
    if not path.is_absolute() or path.exists() or path.is_symlink():
        raise ValueError("Output must be a new absolute private directory")
    parent = path.parent.resolve(strict=True)
    if parent != path.parent or any(p.is_symlink() for p in [path.parent, *path.parent.parents]):
        raise ValueError("Output ancestors must be canonical and not symlinks")
    if any((p / ".git").exists() for p in [parent, *parent.parents]):
        raise ValueError("Private service bundle must be outside every Git worktree")
    if os.name != "posix":
        raise ValueError("Generate on the Linux EVE host with umask 077; Windows chmod does not enforce a private ACL")
    if parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o022:
        raise ValueError("Output parent must be owned by this user and not writable by group/others")
    return path


def render(output):
    # cryptography is used only during local PKI preparation, never by the API.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    output = private_destination(output)
    os.umask(0o077)
    output.mkdir(mode=0o700)
    files = {}

    def write(name, content, mode=0o600):
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = content.encode() if isinstance(content, str) else content
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        files[name] = hashlib.sha256(data).hexdigest()

    now = datetime.now(timezone.utc)
    valid_until = now + timedelta(days=30)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab02 private service CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=5)).not_valid_after(valid_until)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    fmt = serialization.PrivateFormat.PKCS8
    no_encryption = serialization.NoEncryption()
    ca_pem = ca.public_bytes(pem)
    # Keep this key only in the operator bundle, never deploy it to DMZ/INTERNAL.
    write("operator-only/ca.key", ca_key.private_bytes(pem, fmt, no_encryption))
    write("operator-only/ca.crt", ca_pem)

    def certificate(common_name, dns, address, usage, key_format=fmt):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        names = [x509.DNSName(dns)]
        if address:
            names.append(x509.IPAddress(ipaddress.ip_address(address)))
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
                .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(valid_until)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        return cert.public_bytes(pem), key.private_bytes(pem, key_format, no_encryption)

    dmz_cert, dmz_key = certificate("api.lab.test", "api.lab.test", "10.10.10.10", ExtendedKeyUsageOID.SERVER_AUTH)
    api_cert, api_key = certificate("api-backend.lab.test", "api-backend.lab.test", "10.10.30.10", ExtendedKeyUsageOID.SERVER_AUTH)
    # mod_ssl SSLProxyMachineCertificateFile requires traditional RSA PKCS1.
    # Keep CA and server key serialization unchanged.
    client_cert, client_key = certificate("dmz-proxy.lab.test", "dmz-proxy.lab.test", None,
                                          ExtendedKeyUsageOID.CLIENT_AUTH,
                                          serialization.PrivateFormat.TraditionalOpenSSL)
    for name, value in {"server.crt": api_cert, "server.key": api_key, "ca.crt": ca_pem}.items():
        write("internal/etc/lab02-api/" + name, value)
    for name, value in {"server.crt": dmz_cert, "server.key": dmz_key, "ca.crt": ca_pem,
                        "proxy-client.pem": client_cert + client_key}.items():
        write("dmz/etc/lab02-proxy/" + name, value)
    write("operator-only/client-trust-ca.crt", ca_pem)
    write("internal/opt/lab02-services/corporate_api.py", Path(__file__).with_name("corporate_api.py").read_bytes())
    write("internal/etc/systemd/system/lab02-api.service", """[Unit]
Description=Lab02 measured API target
Requires=lab02-db.service lab02-ldap.service
After=network-online.target lab02-db.service lab02-ldap.service
Wants=network-online.target
[Service]
User=lab02api
Group=lab02api
UMask=0077
ExecStart=/usr/bin/python3 /opt/lab02-services/corporate_api.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/log/lab02-api
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
"""
          )
    write("internal/etc/systemd/system/lab02-ldap.service", """[Unit]
Description=Lab02 loopback directory for measured API authentication
After=network.target
[Service]
Type=simple
User=openldap
Group=openldap
RuntimeDirectory=slapd
RuntimeDirectoryMode=0755
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ExecStart=/usr/sbin/slapd -d 0 -f /etc/ldap/lab02/slapd.conf -h ldap://127.0.0.1:389/
Restart=on-failure
RestartSec=3
UMask=0077
[Install]
WantedBy=multi-user.target
"""
          )
    write("internal/etc/ldap/lab02/slapd.conf", """include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile /run/slapd/lab02-slapd.pid
argsfile /run/slapd/lab02-slapd.args
modulepath /usr/lib/ldap
moduleload back_mdb
database mdb
maxsize 1073741824
suffix "dc=lab,dc=test"
directory /var/lib/ldap/lab02
index objectClass eq
index uid eq
access to attrs=userPassword by anonymous auth by self write by * none
access to * by self read by * none
"""
          )
    credentials = {name: secrets.token_urlsafe(24) for name in ("alice", "bob")}
    write("operator-only/users.json", json.dumps(credentials, indent=2) + "\n")
    ldif = """dn: dc=lab,dc=test
objectClass: top
objectClass: dcObject
objectClass: organization
dc: lab
o: Lab02 measured services

dn: ou=people,dc=lab,dc=test
objectClass: organizationalUnit
ou: people

"""
    for username, password in credentials.items():
        ldif += f"dn: uid={username},ou=people,dc=lab,dc=test\nobjectClass: inetOrgPerson\ncn: {username}\nsn: Employee\nuid: {username}\nuserPassword: {ssha(password)}\n\n"
    write("internal/bootstrap/directory.ldif", ldif)
    write("internal/bootstrap/database.sql", """CREATE ROLE lab02api LOGIN;
CREATE DATABASE lab02_app OWNER lab02api;
\\connect lab02_app
SET ROLE lab02api;
CREATE TABLE sessions (cookie_hash text PRIMARY KEY, session_id text NOT NULL UNIQUE, principal_id text, expires_epoch double precision NOT NULL);
CREATE TABLE items (item_id integer PRIMARY KEY, owner text NOT NULL, title text NOT NULL);
INSERT INTO items VALUES (1,'alice','Quarterly inventory'),(2,'bob','Service availability report');
"""
          )
    write("internal/etc/bind/lab02.named.conf", """options {
 directory "/var/cache/bind";
 listen-on { 10.10.30.10; };
 listen-on-v6 { none; };
 recursion no;
 allow-query { 10.10.20.0/24; 10.10.30.0/24; 10.10.10.0/24; };
 allow-transfer { none; };
};
zone "lab.test" { type master; file "/etc/bind/lab02.db.lab.test"; };
"""
          )
    write("internal/etc/bind/lab02.db.lab.test", """$TTL 60
@ IN SOA ns.lab.test. hostmaster.lab.test. (1 60 60 3600 60)
@ IN NS ns.lab.test.
ns IN A 10.10.30.10
api IN A 10.10.10.10
api-backend IN A 10.10.30.10
"""
          )
    write("internal/etc/systemd/system/lab02-dns.service", """[Unit]
Description=Lab02 authoritative lab.test DNS only
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=bind
Group=bind
RuntimeDirectory=named
RuntimeDirectoryMode=0755
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ExecStart=/usr/sbin/named -f -c /etc/bind/lab02.named.conf
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""
          )
    write("dmz/etc/apache2/ports.conf", "Listen 10.10.10.10:443\n")
    write("dmz/etc/apache2/sites-available/lab02-api.conf", """<VirtualHost 10.10.10.10:443>
 ServerName api.lab.test
 SSLEngine On
 SSLProtocol -all +TLSv1.2 +TLSv1.3
 SSLCertificateFile /etc/lab02-proxy/server.crt
 SSLCertificateKeyFile /etc/lab02-proxy/server.key
 SSLProxyEngine On
 SSLProxyVerify require
 SSLProxyCheckPeerName On
 SSLProxyCACertificateFile /etc/lab02-proxy/ca.crt
 SSLProxyMachineCertificateFile /etc/lab02-proxy/proxy-client.pem
 ProxyPreserveHost Off
 ProxyAddHeaders Off
 RequestHeader unset Forwarded
 RequestHeader unset X-Real-IP
 RequestHeader unset X-Forwarded-For
 RequestHeader set X-Forwarded-For "expr=%{CONN_REMOTE_ADDR}"
 ProxyPass / https://api-backend.lab.test:8443/ connectiontimeout=3 timeout=5
 ProxyPassReverse / https://api-backend.lab.test:8443/
 SecRuleEngine On
 SecRequestBodyAccess On
 SecResponseBodyAccess Off
 SecRequestBodyLimit 8192
 SecRequestBodyNoFilesLimit 8192
 SecAuditEngine RelevantOnly
 SecAuditLogType Serial
 SecAuditLog /var/log/apache2/lab02-waf-audit.log
 SecAuditLogParts AZ
 ErrorLog /var/log/apache2/lab02-error.log
 LogLevel warn
</VirtualHost>
"""
          )
    for role in ("internal", "dmz"):
        role_files = {name[len(role) + 1:]: digest for name, digest in files.items() if name.startswith(role + "/")}
        write(role + "/manifest.json", json.dumps({"schema_version": 1,
              "status": "private_service_role_bundle_not_deployed", "role": role,
              "files": role_files}, indent=2) + "\n")
    write("manifest.json", json.dumps({"schema_version": 1, "status": "private_service_bundle_not_deployed",
          "created_utc": now.isoformat(), "certificate_expires_utc": valid_until.isoformat(),
          "files": dict(files)}, indent=2) + "\n")
    return {"output": str(output), "files": len(files), "status": "rendered_only", "certificate_expires_utc": valid_until.isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    print(json.dumps(render(parser.parse_args().output), indent=2))


if __name__ == "__main__":
    main()
