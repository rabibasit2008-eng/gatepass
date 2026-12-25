"""Creates a self-signed certificate so GatePass can run over HTTPS on your own network.

Usage:   python make_cert.py              (uses this computer's network address automatically)
         python make_cert.py 192.168.1.50 (adds more addresses)
Run it again whenever this computer's network address changes (for example on a new Wi-Fi).
"""
import datetime
import ipaddress
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CERT_DIR = Path(__file__).resolve().parent / "instance" / "certs"
CERT_PATH = CERT_DIR / "gatepass-cert.pem"
KEY_PATH = CERT_DIR / "gatepass-key.pem"


def lan_ip():
    """The address other devices on your network would use to reach this computer."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("8.8.8.8", 80))   # nothing is sent: this only asks which address would be used
        return probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()


def make_certificate(extra_ips=(), days=90):
    """Return (certificate_pem, private_key_pem, addresses). Raises ValueError for a bad address."""
    addresses = ["127.0.0.1"]
    detected = lan_ip()
    if detected:
        addresses.append(detected)
    for text in extra_ips:
        addresses.append(str(ipaddress.ip_address(text)))   # ValueError if it is not an address
    addresses = list(dict.fromkeys(addresses))               # remove duplicates, keep the order

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "GatePass local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(a)) for a in addresses]

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert_pem, key_pem, addresses


def main():
    try:
        cert_pem, key_pem, addresses = make_certificate(sys.argv[1:])
    except ValueError as error:
        raise SystemExit(f"That is not a valid network address: {error}")
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    CERT_PATH.write_bytes(cert_pem)
    KEY_PATH.write_bytes(key_pem)
    print("Certificate written to:", CERT_PATH)
    print("Private key written to:", KEY_PATH, "(keep it private; it is not in version control)")
    print("Valid for: localhost and", ", ".join(addresses))
    print()
    print("Start the server with:   python run.py --https")
    for address in addresses:
        print(f"Then open:               https://{address}:5000")
    print("The browser will warn that the certificate is not trusted (it is self-signed). "
          "Choose Advanced, then Proceed.")


if __name__ == "__main__":
    main()