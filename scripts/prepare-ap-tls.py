#!/usr/bin/env python3
"""Offline, single-device issuance. Never install, connect or change an active inventory."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ap_ingress import PREFIX, unique, validate_inventory


def private(path):
    item = path.lstat()
    if not (stat.S_ISREG(item.st_mode) and item.st_uid == os.geteuid()
            and not item.st_mode & 0o077 and item.st_nlink == 1):
        raise ValueError("Protect the offline issuer key (0600, current owner, one link)")
    return path.read_bytes()


def write(path, data):
    with path.open("xb") as stream:
        stream.write(data if isinstance(data, bytes) else data.encode())


def verify(ca, cert, purpose, *extra):
    subprocess.run(["openssl", "verify", "-CAfile", str(ca), "-no-CApath", "-no-CAstore",
                    "-purpose", purpose, *extra, str(cert)], check=True, stdout=subprocess.DEVNULL)


def tunnel_config(identity, endpoint, port, syslog, telemetry, slot):
    if not syslog and not telemetry:
        raise ValueError("Select at least one stream")
    directory = "/etc/roamwatch-tls/" + slot
    lines = ["foreground = yes", "syslog = no", "pid =", "debug = warning",
             "setuid = 65534", "setgid = 65534"]
    for enabled, name, local in ((syslog, "syslog", 15515), (telemetry, "telemetry", 15516)):
        if enabled:
            lines += ["", f"[{name}]", "client = yes", f"accept = 127.0.0.1:{local}",
                      f"connect = {endpoint}:{port}", "verifyChain = yes", f"checkIP = {identity}",
                      f"CAfile = {directory}/server-ca.crt", f"cert = {directory}/client.crt",
                      f"key = {directory}/client.key",
                      "sslVersionMin = TLSv1.2", "TIMEOUTconnect = 4", "TIMEOUTclose = 1",
                      "TIMEOUTidle = 900"]
    return "\n".join(lines) + "\n"


def prepare(args):
    os.umask(0o077)
    data = json.loads(args.inventory.read_bytes(), object_pairs_hook=unique)
    aps, _ = validate_inventory(data)
    if args.ap not in aps or not 1 <= args.days <= 90 or not 1 <= args.overlap <= 86400:
        raise ValueError("Unknown AP or invalid lifetime")
    if not 1024 <= args.port <= 65535:
        raise ValueError("Invalid TLS port")
    for address in (args.server_ip, args.destination):
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError("Invalid endpoint or SAN")
    verify(args.server_ca, args.server_cert, "sslserver", "-verify_ip", str(args.server_ip))
    ap = aps[args.ap]
    now = datetime.now(timezone.utc)
    epoch = int(now.timestamp())
    old = ap["pins"]
    if len(old) == 2 and old[1]["end"] > epoch:
        raise ValueError("Finish the previous overlap first")
    ca = x509.load_pem_x509_certificate(args.issuer_cert.read_bytes())
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Not a CA")
    ca_key = serialization.load_pem_private_key(private(args.issuer_key), password=None)
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey) or ca_key.key_size < 256:
        raise ValueError("Use a dedicated offline EC issuer, at least P-256")
    key = ec.generate_private_key(ec.SECP256R1())
    begin, end = now - timedelta(minutes=2), now + timedelta(days=args.days)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.ap)]))
            .issuer_name(ca.subject).serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(begin).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(PREFIX + args.ap)]), False)
            .sign(ca_key, hashes.SHA256()))
    pin = cert.fingerprint(hashes.SHA256()).hex()
    config = tunnel_config(args.server_ip, args.destination, args.port, args.syslog, args.telemetry, pin)
    ap["pins"] = [{"sha256": pin}]
    if old:
        ap["pins"].append({"sha256": old[0]["sha256"], "start": epoch, "end": epoch + args.overlap})
    validate_inventory(data)
    # Create an entirely new staging area. A partial failure never publishes active.
    args.out.mkdir(mode=0o700)
    slot = args.out / pin
    slot.mkdir(mode=0o700)
    write(slot / "client.crt", cert.public_bytes(serialization.Encoding.PEM))
    verify(args.issuer_cert, slot / "client.crt", "sslclient")
    verify(args.issuer_cert, slot / "client.crt", "sslclient", "-attime", str(int(end.timestamp()) - 1))
    write(slot / "client.key", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    server_ca = x509.load_pem_x509_certificate(args.server_ca.read_bytes())
    write(slot / "server-ca.crt", server_ca.public_bytes(serialization.Encoding.PEM))
    verify(slot / "server-ca.crt", args.server_cert, "sslserver", "-verify_ip", str(args.server_ip))
    write(slot / "tunnel.conf", config)
    write(slot / "validity", f"{int(begin.timestamp())} {int(end.timestamp())}\n")
    checks = "".join(hashlib.sha256((slot / name).read_bytes()).hexdigest() + "  " + name + "\n"
                     for name in ("client.crt", "client.key", "server-ca.crt", "tunnel.conf", "validity"))
    write(args.out / "sha256", checks)
    write(args.out / "aps.next.json", json.dumps(data, indent=2) + "\n")
    write(args.out / "active", pin + "\n")
    return pin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "issuer-key", "issuer-cert", "server-ca", "server-cert", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--ap", required=True)
    parser.add_argument("--destination", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--server-ip", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--port", type=int, default=15514)
    parser.add_argument("--days", type=int, default=60)
    parser.add_argument("--overlap", type=int, default=3600)
    parser.add_argument("--syslog", action="store_true")
    parser.add_argument("--telemetry", action="store_true")
    args = parser.parse_args()
    try:
        prepare(args)
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Offline enrollment failed ({type(error).__name__}). Discard partial staging output.")
    print("New offline slot ready for review. No active inventory or AP changed.")


if __name__ == "__main__":
    main()
