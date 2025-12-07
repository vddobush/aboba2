import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def _now_utc():
    return datetime.now(timezone.utc)


def _write_pem_key(key, path):
    with open(path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )


def _write_pem_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(encoding=serialization.Encoding.PEM))


def _load_pem_key(path):
    with open(path, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=None)


def _load_pem_cert(path):
    with open(path, "rb") as f:
        data = f.read()
    return x509.load_pem_x509_certificate(data)

def issue_idevid(manufacturer_name, device_id, output_dir):
    """
    Ensure that a PKI for ‘manufacturer_name‘ exists:
    - a manufacturer root CA (self-signed)
    - a manufacturer Device CA intermediate, signed by the root

    If they do not exist yet, create them and store their keys & certificates
    under ‘output_dir/manufacturer_name/‘.

    Then create a new key pair for the device and issue an IDevID certificate
    for this key with:
    - Subject CN = device_id
    - Subject O = manufacturer_name

    The IDevID certificate must be signed by the manufacturer’s Device CA.

    Store at least:
    - the device private key (PEM)
    - the device IDevID certificate (PEM)
    - the manufacturer’s root CA certificate (PEM)
    - the manufacturer’s Device CA certificate (PEM)

    All files must be stored under ‘output_dir/manufacturer_name/‘
    using reasonable file names (e.g., device_id_cert.pem,
    device_id_key.pem, root_ca.pem, device_ca.pem).

    In addition, create a subdirectory
    ‘output_dir/manufacturer_name/chain/‘ and store all intermediate
    manufacturer CA certificates needed to validate the IDevID there
    (at minimum, the manufacturer Device CA certificate).
    """

    # Base directories
    base_dir = os.path.join(output_dir, manufacturer_name)
    chain_dir = os.path.join(base_dir, "chain")

    os.makedirs(base_dir, exist_ok=True)
    os.makedirs(chain_dir, exist_ok=True)

    # Paths for CA
    root_key_path = os.path.join(base_dir, "root_ca_key.pem")
    root_cert_path = os.path.join(base_dir, "root_ca.pem")

    device_ca_key_path = os.path.join(base_dir, "device_ca_key.pem")
    device_ca_cert_path = os.path.join(base_dir, "device_ca.pem")

    # 1. Ensure manufacturer root CA exists
    if os.path.exists(root_key_path) and os.path.exists(root_cert_path):
        root_key = _load_pem_key(root_key_path)
        root_cert = _load_pem_cert(root_cert_path)
    else:
        # Generate new root CA key
        root_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, f"{manufacturer_name} Root CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, manufacturer_name),
            ]
        )

        now = _now_utc()
        root_builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )

        root_cert = root_builder.sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )

        # Store root CA key and cert
        _write_pem_key(root_key, root_key_path)
        _write_pem_cert(root_cert, root_cert_path)

    # 2. Ensure manufacturer Device CA intermediate exists
    if os.path.exists(device_ca_key_path) and os.path.exists(device_ca_cert_path):
        device_ca_key = _load_pem_key(device_ca_key_path)
        device_ca_cert = _load_pem_cert(device_ca_cert_path)
    else:
        device_ca_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )

        device_ca_subject = x509.Name(
            [
                x509.NameAttribute(
                    NameOID.COMMON_NAME, f"{manufacturer_name} Device CA"
                ),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, manufacturer_name),
            ]
        )

        now = _now_utc()
        device_ca_builder = (
            x509.CertificateBuilder()
            .subject_name(device_ca_subject)
            .issuer_name(root_cert.subject)
            .public_key(device_ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )

        device_ca_cert = device_ca_builder.sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )

        # Store Device CA key and cert
        _write_pem_key(device_ca_key, device_ca_key_path)
        _write_pem_cert(device_ca_cert, device_ca_cert_path)

    # Ensure Device CA certificate is in the chain/ directory
    chain_device_ca_path = os.path.join(chain_dir, "device_ca.pem")
    _write_pem_cert(device_ca_cert, chain_device_ca_path)

    # 3. Issue a new IDevID certificate for this device
    device_key_path = os.path.join(base_dir, f"{device_id}_key.pem")
    device_cert_path = os.path.join(base_dir, f"{device_id}_cert.pem")

    # Generate new device key pair
    device_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, device_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, manufacturer_name),
        ]
    )

    now = _now_utc()
    device_cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(device_ca_cert.subject)
        .public_key(device_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    )

    device_cert = device_cert_builder.sign(
        private_key=device_ca_key,
        algorithm=hashes.SHA256(),
    )

    # Store device key and certificate
    _write_pem_key(device_key, device_key_path)
    _write_pem_cert(device_cert, device_cert_path)


def main():
    try:
        if len(sys.argv) != 5:
            raise ValueError("Wrong number of arguments")

        command = sys.argv[1]
        manufacturer_name = sys.argv[2]
        device_id = sys.argv[3]
        output_dir = sys.argv[4]

        if command != "issueIDevID":
            raise ValueError("Unknown command")

        issue_idevid(manufacturer_name, device_id, output_dir)
        print("OK")

    except Exception:
        print("ERROR")
        sys.exit(1)


if __name__ == "__main__":
    main()
