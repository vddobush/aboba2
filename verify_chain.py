import os
import sys
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec, ed25519, ed448, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


# -------------------------------------------------------------------
# Helper loading functions
# -------------------------------------------------------------------

def _load_cert(path):
    """Load a PEM or DER X.509 certificate from path."""
    with open(path, "rb") as f:
        data = f.read()

    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        return x509.load_der_x509_certificate(data)


def _load_crl(path):
    """Load a PEM or DER X.509 CRL from path."""
    with open(path, "rb") as f:
        data = f.read()

    try:
        return x509.load_pem_x509_crl(data)
    except ValueError:
        return x509.load_der_x509_crl(data)


def _load_all_certs_from_dir(directory):
    certs = []
    if not os.path.isdir(directory):
        return certs

    for name in sorted(os.listdir(directory)):
        full = os.path.join(directory, name)
        if not os.path.isfile(full):
            continue
        try:
            cert = _load_cert(full)
            certs.append(cert)
        except Exception:
            # Ignore files that are not certificates
            continue
    return certs


def _load_all_crls_from_dir(directory):
    crls = []
    if not os.path.isdir(directory):
        return crls

    for name in sorted(os.listdir(directory)):
        full = os.path.join(directory, name)
        if not os.path.isfile(full):
            continue
        try:
            crl = _load_crl(full)
            crls.append(crl)
        except Exception:
            # Ignore files that are not CRLs
            continue
    return crls


def _to_utc(dt):
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# -------------------------------------------------------------------
# Signature verification helpers
# -------------------------------------------------------------------

def _verify_signature(public_key, signature, data, hash_algorithm):
    """
    Verify a signature with the given public key and hash_algorithm.
    Returns True if valid, False otherwise.
    """
    try:
        # EdDSA keys do not use an external hash algorithm
        if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            public_key.verify(signature, data)
            return True

        # For most "normal" RSA/DSA/ECDSA signatures, we use the hash algorithm
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                data,
                padding.PKCS1v15(),
                hash_algorithm,
            )
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(
                signature,
                data,
                hash_algorithm,
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                signature,
                data,
                ec.ECDSA(hash_algorithm),
            )
        else:
            # Fallback: try RSA-style verification
            public_key.verify(
                signature,
                data,
                padding.PKCS1v15(),
                hash_algorithm,
            )

        return True
    except Exception:
        return False


# -------------------------------------------------------------------
# Core validation logic
# -------------------------------------------------------------------

def validate_chain(leaf_path, intermediates_dir, roots_dir, crls_dir, expected_identity):
    """
    Validate the certificate chain for the leaf certificate at leaf_path.
    Return (result, reason) where:
    - result is "ACCEPT" or "REJECT"
    - reason is a short human-readable string explaining the first
      encountered problem, or "OK" if result == "ACCEPT".
    """

    # Helper to make early REJECTs easy
    def reject(reason):
        return "REJECT", reason

    # 1. Load leaf, intermediates, roots, CRLs
    leaf_cert = _load_cert(leaf_path)
    intermediates = _load_all_certs_from_dir(intermediates_dir)
    roots = _load_all_certs_from_dir(roots_dir)
    crls = _load_all_crls_from_dir(crls_dir)

    if not roots:
        return reject("No trusted roots found")

    # Index roots and intermediates by subject DN string
    def dn_str(name):
        # Use RFC 4514 string representation as a stable key
        return name.rfc4514_string()

    roots_by_subject = {dn_str(c.subject): c for c in roots}
    inter_by_subject = {dn_str(c.subject): c for c in intermediates}

    # 1. Build a chain from leaf to a trusted root by matching issuer/subject DNs
    chain = [leaf_cert]
    current = leaf_cert

    # For loop bound: number of intermediates + roots should be enough
    max_steps = len(intermediates) + len(roots) + 2
    for _ in range(max_steps):
        # If self-signed, we reached a potential root
        if current.issuer == current.subject:
            subj = dn_str(current.subject)
            if subj in roots_by_subject:
                root_cert = roots_by_subject[subj]
                if current is not root_cert:
                    chain.append(root_cert)
                break
            else:
                return reject("Chain does not terminate at a trusted root")

        issuer_dn = dn_str(current.issuer)

        # Prefer an intermediate if present; otherwise, maybe direct root
        if issuer_dn in inter_by_subject:
            issuer_cert = inter_by_subject[issuer_dn]
        elif issuer_dn in roots_by_subject:
            issuer_cert = roots_by_subject[issuer_dn]
        else:
            return reject("Missing intermediate or root for issuer")

        chain.append(issuer_cert)
        current = issuer_cert
    else:
        # Loop exhausted without finding a trusted root
        return reject("Failed to build a complete chain to a trusted root")

    # After building chain, ensure top of chain is exactly a root from roots_dir
    top = chain[-1]
    if dn_str(top.subject) not in roots_by_subject:
        return reject("Top of chain is not a trusted root")

    # 2. Verify each certificate’s signature using its issuer’s public key
    # Verify all non-root certs against the next cert in the chain
    for i in range(len(chain) - 1):
        cert = chain[i]
        issuer = chain[i + 1]
        if not _verify_signature(
            issuer.public_key(),
            cert.signature,
            cert.tbs_certificate_bytes,
            cert.signature_hash_algorithm,
        ):
            return reject("Invalid certificate signature")

    # Also verify root self-signature
    root_cert = chain[-1]
    if not _verify_signature(
        root_cert.public_key(),
        root_cert.signature,
        root_cert.tbs_certificate_bytes,
        root_cert.signature_hash_algorithm,
    ):
        return reject("Invalid root self-signature")

    # 4. Check all certificates’ validity periods against current UTC time
    now = datetime.now(timezone.utc)
    for cert in chain:
        nb = _to_utc(cert.not_valid_before)
        na = _to_utc(cert.not_valid_after)
        if now < nb:
            return reject("Certificate not yet valid")
        if now > na:
            return reject("Certificate expired")

    # 5. Enforce CA / non-CA constraints
    # Leaf must NOT be a CA
    leaf = chain[0]
    try:
        leaf_bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if leaf_bc.ca:
            return reject("Leaf certificate must not be a CA")
    except x509.ExtensionNotFound:
        # Missing BasicConstraints on leaf is fine (treated as not a CA)
        pass

    # All issuers (intermediates and root) must be CA:TRUE
    for issuer_cert in chain[1:]:
        try:
            bc = issuer_cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            if not bc.ca:
                return reject("Issuer certificate is not a CA")
        except x509.ExtensionNotFound:
            return reject("Issuer certificate missing BasicConstraints CA:TRUE")

    # 6. Check revocation using offline CRLs
    # Group CRLs by issuer DN
    crls_by_issuer = {}
    for crl in crls:
        issuer_dn = dn_str(crl.issuer)
        crls_by_issuer.setdefault(issuer_dn, []).append(crl)

    # Subject map for chain to find issuer certs for CRLs
    chain_by_subject = {dn_str(c.subject): c for c in chain}

    # For each cert in the chain except the root:
    for cert in chain[:-1]:
        issuer_dn = dn_str(cert.issuer)
        relevant_crls = crls_by_issuer.get(issuer_dn, [])
        if not relevant_crls:
            continue

        issuer_cert = chain_by_subject.get(issuer_dn)
        if issuer_cert is None:
            # If we somehow do not have the issuer cert, we cannot use these CRLs
            continue

        issuer_pub = issuer_cert.public_key()

        for crl in relevant_crls:
            # Verify CRL signature; if invalid, ignore this CRL
            if not _verify_signature(
                issuer_pub,
                crl.signature,
                crl.tbs_certlist_bytes,
                crl.signature_hash_algorithm,
            ):
                continue

            # If the serial number appears in this valid CRL, it's revoked
            for revoked in crl:
                if revoked.serial_number == cert.serial_number:
                    return reject("Certificate revoked")

    # 7. Check that the leaf’s Subject CN equals expected_identity
    try:
        cn_attr = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0]
        leaf_cn = cn_attr.value
    except IndexError:
        leaf_cn = ""

    if leaf_cn != expected_identity:
        return reject("Leaf Subject CN does not match expected identity")

    # All checks passed
    return "ACCEPT", "OK"


# -------------------------------------------------------------------
# Command-line interface
# -------------------------------------------------------------------

def main():
    try:
        # Arguments:
        # 1: script name
        # 2: leaf_path
        # 3: intermediates_dir
        # 4: roots_dir
        # 5: crls_dir
        # 6: expected_identity
        if len(sys.argv) != 6:
            raise ValueError("Wrong number of arguments")

        leaf_path = sys.argv[1]
        intermediates_dir = sys.argv[2]
        roots_dir = sys.argv[3]
        crls_dir = sys.argv[4]
        expected_identity = sys.argv[5]

        result, reason = validate_chain(
            leaf_path,
            intermediates_dir,
            roots_dir,
            crls_dir,
            expected_identity,
        )

        if result == "ACCEPT":
            # As in the examples: just print "ACCEPT" on success
            print("ACCEPT")
        else:
            # REJECT: <reason>
            print(f"REJECT: {reason}")

    except Exception:
        # On any error or exception, print ERROR and exit non-zero
        print("ERROR")
        sys.exit(1)


if __name__ == "__main__":
    main()
