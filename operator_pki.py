#!/usr/bin/env python3
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from verify_chain import validate_chain


# -------------------------------------------------------------------
# Helper functions
# -------------------------------------------------------------------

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


# -------------------------------------------------------------------
# Core logic
# -------------------------------------------------------------------

def onboard_device(
    operator_name: str,
    local_cn: str,
    idevid_cert_path: str,
    idevid_chain_dir: str,
    manufacturer_roots_dir: str,
    manufacturer_crls_dir: str,
    output_dir: str,
):
    """
    Part 2: OnboardDevice

    - Ensure operator PKI (root CA + Device CA) exists
      in output_dir/operator_name/.
    - Validate the device's IDevID (cert + chain) against the
      manufacturer roots and CRLs using validate_chain.
    - If validation succeeds, issue an LDevID under the operator's
      Device CA for this device.
    """

    # Base dirs
    base_dir = os.path.join(output_dir, operator_name)
    chain_dir = os.path.join(base_dir, "chain")
    os.makedirs(base_dir, exist_ok=True)
    os.makedirs(chain_dir, exist_ok=True)

    root_key_path = os.path.join(base_dir, "root_ca_key.pem")
    root_cert_path = os.path.join(base_dir, "root_ca.pem")
    device_ca_key_path = os.path.join(base_dir, "device_ca_key.pem")
    device_ca_cert_path = os.path.join(base_dir, "device_ca.pem")

    # ----------------------------------------------------------------
    # 1. Ensure operator root CA exists
    # ----------------------------------------------------------------
    if os.path.exists(root_key_path) and os.path.exists(root_cert_path):
        root_key = _load_pem_key(root_key_path)
        root_cert = _load_pem_cert(root_cert_path)
    else:
        root_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, f"{operator_name} Root CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, operator_name),
            ]
        )

        now = _now_utc()
        builder = (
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

        root_cert = builder.sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )

        _write_pem_key(root_key, root_key_path)
        _write_pem_cert(root_cert, root_cert_path)

    # ----------------------------------------------------------------
    # 2. Ensure operator Device CA exists
    # ----------------------------------------------------------------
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
                x509.NameAttribute(NameOID.COMMON_NAME, f"{operator_name} Device CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, operator_name),
            ]
        )

        now = _now_utc()
        builder = (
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

        device_ca_cert = builder.sign(
            private_key=root_key,
            algorithm=hashes.SHA256(),
        )

        _write_pem_key(device_ca_key, device_ca_key_path)
        _write_pem_cert(device_ca_cert, device_ca_cert_path)

    # Make sure Device CA cert is in operator chain dir
    chain_device_ca_path = os.path.join(chain_dir, "device_ca.pem")
    _write_pem_cert(device_ca_cert, chain_device_ca_path)

    # ----------------------------------------------------------------
    # 3. Load IDevID cert and validate chain
    # ----------------------------------------------------------------
    idevid_cert = _load_pem_cert(idevid_cert_path)

    # expected_identity = Subject CN from IDevID (hardware ID)
    try:
        idevid_cn_attr = idevid_cert.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME
        )[0]
        idevid_subject_cn = idevid_cn_attr.value
    except IndexError:
        raise RuntimeError("IDevID certificate has no Subject CN")

    result, reason = validate_chain(
        idevid_cert_path,
        idevid_chain_dir,
        manufacturer_roots_dir,
        manufacturer_crls_dir,
        idevid_subject_cn,
    )

    if result != "ACCEPT":
        raise RuntimeError(f"IDevID validation failed: {reason}")

    # ----------------------------------------------------------------
    # 4. Issue LDevID using the IDevID public key
    # ----------------------------------------------------------------
    device_public_key = idevid_cert.public_key()

    ldevid_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, local_cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, operator_name),
        ]
    )

    now = _now_utc()
    builder = (
        x509.CertificateBuilder()
        .subject_name(ldevid_subject)
        .issuer_name(device_ca_cert.subject)
        .public_key(device_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=5 * 365))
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

    ldevid_cert = builder.sign(
        private_key=device_ca_key,
        algorithm=hashes.SHA256(),
    )

    ldevid_cert_path = os.path.join(base_dir, f"{local_cn}_ldevid.pem")
    _write_pem_cert(ldevid_cert, ldevid_cert_path)


# -------------------------------------------------------------------
# CLI
# -------------------------------------------------------------------

def main():
    try:
        # 1: script
        # 2: "onboardDevice"
        # 3: operator_name
        # 4: local_cn
        # 5: idevid_cert_path
        # 6: idevid_chain_dir
        # 7: manufacturer_roots_dir
        # 8: manufacturer_crls_dir
        # 9: output_dir
        if len(sys.argv) != 9:
            raise ValueError("Wrong number of arguments")

        command = sys.argv[1]
        if command != "onboardDevice":
            raise ValueError("Unknown command")

        operator_name = sys.argv[2]
        local_cn = sys.argv[3]
        idevid_cert_path = sys.argv[4]
        idevid_chain_dir = sys.argv[5]
        manufacturer_roots_dir = sys.argv[6]
        manufacturer_crls_dir = sys.argv[7]
        output_dir = sys.argv[8]

        onboard_device(
            operator_name,
            local_cn,
            idevid_cert_path,
            idevid_chain_dir,
            manufacturer_roots_dir,
            manufacturer_crls_dir,
            output_dir,
        )

        print("OK")

    except Exception:
        # For the assignment: collapse all failures into "ERROR"
        print("ERROR")
        sys.exit(1)


if __name__ == "__main__":
    main()
