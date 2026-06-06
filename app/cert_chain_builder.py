from cryptography import x509
from typing import List, Dict, Optional, Tuple
from datetime import datetime, timezone

from .models import (
    ChainBuildRequest,
    ChainBuildResult,
    CertificateFormat,
)
from .cert_parser import (
    load_certificate,
    parse_certificate,
    get_cert_subject_key_identifier,
    get_cert_authority_key_identifier,
    name_to_string,
)


def _is_issuer_of(potential_issuer: x509.Certificate, cert: x509.Certificate) -> bool:
    if potential_issuer.subject != cert.issuer:
        return False

    aki = get_cert_authority_key_identifier(cert)
    ski = get_cert_subject_key_identifier(potential_issuer)

    if aki is not None and ski is not None:
        return aki == ski

    return True


def _find_issuer(
    cert: x509.Certificate,
    pool: List[x509.Certificate],
    used_serials: set
) -> Optional[x509.Certificate]:
    for issuer in pool:
        if issuer.serial_number in used_serials:
            continue
        if _is_issuer_of(issuer, cert):
            return issuer
    return None


def _is_self_signed(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def build_certificate_chain(request: ChainBuildRequest) -> ChainBuildResult:
    try:
        leaf_cert = load_certificate(request.leaf_certificate, request.format)
    except Exception as e:
        return ChainBuildResult(
            success=False,
            missing_issuers=[f"Failed to load leaf certificate: {str(e)}"]
        )

    intermediates = []
    for i, cert_data in enumerate(request.intermediate_certificates):
        try:
            cert = load_certificate(cert_data, request.format)
            intermediates.append(cert)
        except Exception as e:
            return ChainBuildResult(
                success=False,
                missing_issuers=[f"Failed to load intermediate certificate at index {i}: {str(e)}"]
            )

    chain: List[x509.Certificate] = [leaf_cert]
    used_serials = {leaf_cert.serial_number}
    missing_issuers: List[str] = []
    ordered_issuer_subject: List[str] = [
        f"Subject: {name_to_string(leaf_cert.subject)}, Issuer: {name_to_string(leaf_cert.issuer)}"
    ]

    current_cert = leaf_cert
    max_iterations = len(intermediates) + 10
    iterations = 0

    while iterations < max_iterations:
        iterations += 1

        if _is_self_signed(current_cert):
            break

        issuer = _find_issuer(current_cert, intermediates, used_serials)

        if issuer is None:
            missing_issuers.append(name_to_string(current_cert.issuer))
            break

        chain.append(issuer)
        used_serials.add(issuer.serial_number)
        ordered_issuer_subject.append(
            f"Subject: {name_to_string(issuer.subject)}, Issuer: {name_to_string(issuer.issuer)}"
        )
        current_cert = issuer

    parsed_chain = []
    for cert in chain:
        pem = cert.public_bytes(
            encoding=x509.Encoding.PEM
        ).decode('ascii')
        parsed = parse_certificate(pem, CertificateFormat.PEM)
        parsed_chain.append(parsed)

    success = len(missing_issuers) == 0 and _is_self_signed(chain[-1])

    return ChainBuildResult(
        success=success,
        chain=parsed_chain,
        missing_issuers=missing_issuers,
        ordered_issuer_subject=ordered_issuer_subject
    )


def build_chain_from_certs(
    leaf_cert: x509.Certificate,
    intermediates: List[x509.Certificate],
    trust_roots: List[x509.Certificate]
) -> Tuple[bool, List[x509.Certificate], List[str]]:
    all_certs = intermediates + trust_roots
    chain: List[x509.Certificate] = [leaf_cert]
    used_serials = {leaf_cert.serial_number}
    missing_issuers: List[str] = []

    current_cert = leaf_cert
    max_iterations = len(all_certs) + 10
    iterations = 0

    while iterations < max_iterations:
        iterations += 1

        if _is_self_signed(current_cert):
            break

        issuer = _find_issuer(current_cert, all_certs, used_serials)

        if issuer is None:
            missing_issuers.append(name_to_string(current_cert.issuer))
            break

        chain.append(issuer)
        used_serials.add(issuer.serial_number)
        current_cert = issuer

    success = len(missing_issuers) == 0

    in_trust_roots = any(
        root.serial_number == chain[-1].serial_number
        for root in trust_roots
    )
    if not in_trust_roots and not _is_self_signed(chain[-1]):
        success = False
        if name_to_string(chain[-1].issuer) not in missing_issuers:
            missing_issuers.append(name_to_string(chain[-1].issuer))

    return success, chain, missing_issuers
