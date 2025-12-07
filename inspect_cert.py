import sys
from datetime import timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization


def _load_cert(path):
    with open(path, "rb") as f:
        data = f.read()

    try:
        # Try PEM firstly
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        # Fallback to DER
        return x509.load_der_x509_certificate(data)


def describe_certificate(cert_path):
    """
    Load the X.509 certificate at cert_path (PEM/DER) and
    return [subject_cn, issuer_cn, not_before_iso, not_after_iso, is_ca].
    - subject_cn: Subject Common Name (or empty string).
    - issuer_cn: Issuer Common Name (or empty string).
    - not_before_iso, not_after_iso: ISO 8601 UTC timestamps.
    - is_ca: "True" if BasicConstraints CA:TRUE, else "False".
    """
    cert = _load_cert(cert_path)

    # Subject CN
    try:
        subject_cn_attr = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        subject_cn = subject_cn_attr.value
    except IndexError:
        subject_cn = ""

    # Issuer CN
    try:
        issuer_cn_attr = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        issuer_cn = issuer_cn_attr.value
    except IndexError:
        issuer_cn = ""

    # Validity (convert to UTC ISO 8601)
    def _to_utc_iso(dt):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat()

    not_before_iso = _to_utc_iso(cert.not_valid_before)
    not_after_iso = _to_utc_iso(cert.not_valid_after)

    # BasicConstraints CA flag
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = "True" if bc.ca else "False"
    except x509.ExtensionNotFound:
        # If BasicConstraints is missing, treat as not a CA
        is_ca = "False"

    return [subject_cn, issuer_cn, not_before_iso, not_after_iso, is_ca]


def main():
    if len(sys.argv) != 2:
        print("ERROR")
        sys.exit(1)

    cert_path = sys.argv[1]

    try:
        fields = describe_certificate(cert_path)
        print(",".join(fields))
    except Exception:
        print("ERROR")
        sys.exit(1)


if __name__ == "__main__":
    main()
