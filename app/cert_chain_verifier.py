from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature
from datetime import datetime, timezone
from typing import List, Optional, Tuple, Dict, Any
import ipaddress

from .models import (
    ChainVerificationResult,
    VerificationStep,
    ChainBuildResult,
    CertificateFormat,
)
from .cert_parser import (
    load_certificate,
    parse_certificate,
    name_to_string,
    _parse_name_constraints,
)
from .cert_chain_builder import build_certificate_chain, build_chain_from_certs, _is_self_signed


RECOGNIZED_CRITICAL_EXTENSIONS = {
    "2.5.29.15",  # keyUsage
    "2.5.29.19",  # basicConstraints
    "2.5.29.17",  # subjectAltName
    "2.5.29.30",  # nameConstraints
    "2.5.29.32",  # certificatePolicies
    "2.5.29.33",  # policyMappings
    "2.5.29.36",  # policyConstraints
    "2.5.29.54",  # inhibitAnyPolicy
    "2.5.29.28",  # issuingDistributionPoint
    "1.3.6.1.5.5.7.1.14",  # proxyCertInfo
}


def _verify_signature(cert: x509.Certificate, issuer_cert: x509.Certificate) -> Tuple[bool, Optional[str]]:
    try:
        public_key = issuer_cert.public_key()

        if isinstance(public_key, rsa.RSAPublicKey):
            hash_algo = _get_hash_algorithm(cert.signature_algorithm_oid)
            if hash_algo is None:
                return False, f"Unsupported signature hash algorithm: {cert.signature_algorithm_oid.dotted_string}"

            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hash_algo
            )

        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            hash_algo = _get_hash_algorithm(cert.signature_algorithm_oid)
            if hash_algo is None:
                return False, f"Unsupported signature hash algorithm: {cert.signature_algorithm_oid.dotted_string}"

            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(hash_algo)
            )

        elif isinstance(public_key, dsa.DSAPublicKey):
            hash_algo = _get_hash_algorithm(cert.signature_algorithm_oid)
            if hash_algo is None:
                return False, f"Unsupported signature hash algorithm: {cert.signature_algorithm_oid.dotted_string}"

            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                hash_algo
            )

        else:
            return False, f"Unsupported public key type for signature verification"

        return True, None

    except InvalidSignature:
        return False, "Invalid signature"
    except Exception as e:
        return False, f"Signature verification error: {str(e)}"


def _get_hash_algorithm(sig_oid: x509.ObjectIdentifier) -> Optional[Any]:
    oid_str = sig_oid.dotted_string

    hash_map = {
        "1.2.840.113549.1.1.4": hashes.MD5(),
        "1.2.840.113549.1.1.5": hashes.SHA1(),
        "1.2.840.113549.1.1.11": hashes.SHA256(),
        "1.2.840.113549.1.1.12": hashes.SHA384(),
        "1.2.840.113549.1.1.13": hashes.SHA512(),
        "1.2.840.113549.1.1.14": hashes.SHA224(),
        "1.2.840.10040.4.3": hashes.SHA1(),
        "2.16.840.1.101.3.4.3.1": hashes.SHA224(),
        "2.16.840.1.101.3.4.3.2": hashes.SHA256(),
        "1.2.840.10045.4.1": hashes.SHA1(),
        "1.2.840.10045.4.3.1": hashes.SHA224(),
        "1.2.840.10045.4.3.2": hashes.SHA256(),
        "1.2.840.10045.4.3.3": hashes.SHA384(),
        "1.2.840.10045.4.3.4": hashes.SHA512(),
        "1.3.14.3.2.29": hashes.SHA1(),
    }

    return hash_map.get(oid_str)


def _verify_validity(cert: x509.Certificate, check_time: Optional[datetime] = None) -> Tuple[bool, Optional[str]]:
    if check_time is None:
        check_time = datetime.now(timezone.utc)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    if check_time < not_before:
        return False, f"Certificate not yet valid. Valid from {not_before.isoformat()}, check time {check_time.isoformat()}"

    if check_time > not_after:
        return False, f"Certificate expired. Valid until {not_after.isoformat()}, check time {check_time.isoformat()}"

    return True, None


def _verify_path_length(chain: List[x509.Certificate], index: int) -> Tuple[bool, Optional[str]]:
    if index >= len(chain) - 1:
        return True, None

    issuer = chain[index + 1]

    try:
        bc_ext = issuer.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS)
        bc = bc_ext.value

        if not bc.ca:
            return False, f"Issuer certificate is not a CA (basicConstraints.cA=FALSE)"

        if bc.path_length is not None:
            remaining_certs = index
            if remaining_certs > bc.path_length:
                return False, (
                    f"Path length constraint violated. "
                    f"CA has pathLengthConstraint={bc.path_length}, "
                    f"but {remaining_certs} subordinate certificates remain in the chain"
                )

    except x509.ExtensionNotFound:
        return False, "Issuer certificate missing basicConstraints extension"

    return True, None


def _check_ca_key_usage(cert: x509.Certificate) -> Tuple[bool, Optional[str]]:
    if _is_self_signed(cert):
        return True, None

    try:
        ku_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.KEY_USAGE)
        ku = ku_ext.value

        if not ku.key_cert_sign:
            return False, "CA certificate missing keyCertSign in keyUsage"

    except x509.ExtensionNotFound:
        return False, "CA certificate missing keyUsage extension"

    return True, None


def _verify_name_constraints(chain: List[x509.Certificate], index: int) -> Tuple[bool, Optional[str]]:
    for ca_idx in range(index + 1, len(chain)):
        ca_cert = chain[ca_idx]

        try:
            nc_ext = ca_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.NAME_CONSTRAINTS)
        except x509.ExtensionNotFound:
            continue

        permitted, excluded = _parse_name_constraints(nc_ext)

        cert = chain[index]

        errors = []

        subject = name_to_string(cert.subject)

        for constraint in excluded:
            if constraint.startswith("DNS:"):
                constraint_domain = constraint[4:]
                san_ext = None
                try:
                    san_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                except x509.ExtensionNotFound:
                    pass

                if san_ext:
                    for gn in san_ext.value:
                        if isinstance(gn, x509.DNSName):
                            if _matches_dns_constraint(gn.value, constraint_domain):
                                errors.append(f"DNS name {gn.value} excluded by constraint {constraint}")

            elif constraint.startswith("IP:"):
                constraint_ip = constraint[3:]
                san_ext = None
                try:
                    san_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                except x509.ExtensionNotFound:
                    pass

                if san_ext:
                    for gn in san_ext.value:
                        if isinstance(gn, x509.IPAddress):
                            if _matches_ip_constraint(gn.value, constraint_ip):
                                errors.append(f"IP address {gn.value} excluded by constraint {constraint}")

        for constraint in permitted:
            if constraint.startswith("DNS:"):
                constraint_domain = constraint[4:]
                san_ext = None
                try:
                    san_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                except x509.ExtensionNotFound:
                    pass

                if san_ext:
                    matched_any = False
                    for gn in san_ext.value:
                        if isinstance(gn, x509.DNSName):
                            if _matches_dns_constraint(gn.value, constraint_domain):
                                matched_any = True
                                break
                    if not matched_any:
                        dns_names = [gn.value for gn in san_ext.value if isinstance(gn, x509.DNSName)]
                        errors.append(f"DNS names {dns_names} not within permitted constraint {constraint}")

        if errors:
            return False, "; ".join(errors)

    return True, None


def _matches_dns_constraint(dns_name: str, constraint: str) -> bool:
    dns_lower = dns_name.lower()
    constraint_lower = constraint.lower()

    if dns_lower == constraint_lower:
        return True

    if constraint_lower.startswith("."):
        return dns_lower.endswith(constraint_lower) or dns_lower == constraint_lower[1:]

    return dns_lower.endswith("." + constraint_lower) or dns_lower == constraint_lower


def _matches_ip_constraint(ip_addr, constraint_str: str) -> bool:
    try:
        if "/" in constraint_str:
            network = ipaddress.ip_network(constraint_str, strict=False)
            if isinstance(ip_addr, str):
                addr = ipaddress.ip_address(ip_addr)
            else:
                addr = ip_addr
            return addr in network
        else:
            if isinstance(ip_addr, str):
                return ip_addr == constraint_str
            else:
                return str(ip_addr) == constraint_str
    except Exception:
        return False


def _verify_critical_extensions(cert: x509.Certificate) -> Tuple[bool, Optional[str]]:
    unrecognized = []

    for ext in cert.extensions:
        if ext.critical:
            oid_str = ext.oid.dotted_string
            if oid_str not in RECOGNIZED_CRITICAL_EXTENSIONS:
                unrecognized.append(f"{ext.oid.dotted_string} ({ext.oid._name if hasattr(ext.oid, '_name') else 'unknown'})")

    if unrecognized:
        return False, f"Unrecognized critical extensions: {', '.join(unrecognized)}"

    return True, None


def verify_certificate_chain(
    request: ChainBuildRequest,
    check_time: Optional[datetime] = None,
    trust_roots: Optional[List[x509.Certificate]] = None
) -> ChainVerificationResult:
    try:
        leaf_cert = load_certificate(request.leaf_certificate, request.format)
    except Exception as e:
        return ChainVerificationResult(
            success=False,
            overall_error=f"Failed to load leaf certificate: {str(e)}"
        )

    intermediates = []
    for i, cert_data in enumerate(request.intermediate_certificates):
        try:
            cert = load_certificate(cert_data, request.format)
            intermediates.append(cert)
        except Exception as e:
            return ChainVerificationResult(
                success=False,
                overall_error=f"Failed to load intermediate certificate at index {i}: {str(e)}"
            )

    chain_success, chain_certs, missing_issuers = build_chain_from_certs(
        leaf_cert, intermediates, trust_roots if trust_roots else []
    )

    if not chain_success:
        return ChainVerificationResult(
            success=False,
            overall_error=f"Chain build failed. Missing issuers: {'; '.join(missing_issuers)}"
        )

    return verify_certs_chain(chain_certs, check_time, trust_roots)


def verify_certs_chain(
    certs: List[x509.Certificate],
    check_time: Optional[datetime] = None,
    trust_roots: Optional[List[x509.Certificate]] = None
) -> ChainVerificationResult:
    if not certs:
        return ChainVerificationResult(
            success=False,
            overall_error="Empty certificate chain"
        )

    if check_time is None:
        check_time = datetime.now(timezone.utc)

    steps: List[VerificationStep] = []
    all_passed = True

    for i, cert in enumerate(certs):
        is_self_signed = _is_self_signed(cert)

        step = VerificationStep(
            index=i,
            subject=name_to_string(cert.subject),
            issuer=name_to_string(cert.issuer),
            is_self_signed=is_self_signed,
            all_checks_passed=False
        )

        step.all_checks_passed = True

        validity_ok, validity_err = _verify_validity(cert, check_time)
        step.validity_valid = validity_ok
        step.validity_error = validity_err
        if not validity_ok:
            step.all_checks_passed = False
            all_passed = False

        if not is_self_signed and i < len(certs) - 1:
            issuer = certs[i + 1]

            sig_ok, sig_err = _verify_signature(cert, issuer)
            step.signature_valid = sig_ok
            step.signature_error = sig_err
            if not sig_ok:
                step.all_checks_passed = False
                all_passed = False

            pl_ok, pl_err = _verify_path_length(certs, i)
            step.path_length_valid = pl_ok
            step.path_length_error = pl_err
            if not pl_ok:
                step.all_checks_passed = False
                all_passed = False

            ca_ku_ok, ca_ku_err = _check_ca_key_usage(issuer)
            if not ca_ku_ok and step.path_length_error is None:
                step.path_length_error = ca_ku_err
                step.path_length_valid = False
                step.all_checks_passed = False
                all_passed = False

            nc_ok, nc_err = _verify_name_constraints(certs, i)
            step.name_constraints_valid = nc_ok
            step.name_constraints_error = nc_err
            if not nc_ok:
                step.all_checks_passed = False
                all_passed = False

        elif is_self_signed:
            step.signature_valid = True
            step.signature_error = None
            step.path_length_valid = True
            step.path_length_error = None
            step.name_constraints_valid = True
            step.name_constraints_error = None

        else:
            step.signature_valid = False
            step.signature_error = "No issuer available for signature verification"
            step.path_length_valid = True
            step.path_length_error = None
            step.name_constraints_valid = True
            step.name_constraints_error = None
            step.all_checks_passed = False
            all_passed = False

        ce_ok, ce_err = _verify_critical_extensions(cert)
        step.critical_extensions_valid = ce_ok
        step.critical_extensions_error = ce_err
        if not ce_ok:
            step.all_checks_passed = False
            all_passed = False

        steps.append(step)

    if trust_roots is not None:
        root_cert = certs[-1]
        is_trusted = any(
            root.serial_number == root_cert.serial_number
            for root in trust_roots
        )
        if not is_trusted:
            all_passed = False

    return ChainVerificationResult(
        success=all_passed,
        steps=steps,
        overall_error=None if all_passed else "One or more verification steps failed"
    )



