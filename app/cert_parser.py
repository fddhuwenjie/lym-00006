from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, padding
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
import base64
import binascii

from .models import (
    ParsedCertificate,
    PublicKeyInfo,
    Extension,
    SubjectAlternativeName,
    KeyUsage,
    BasicConstraints,
    CRLDistributionPoint,
    CertificateFormat,
)


OID_NAME_MAP = {
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
    "2.5.4.12": "title",
    "2.5.4.42": "givenName",
    "2.5.4.43": "initials",
    "2.5.4.4": "surname",
    "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "domainComponent",
    "0.9.2342.19200300.100.1.1": "userID",
}


SIG_ALGO_OID_MAP = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10040.4.3": "sha1WithDSA",
    "2.16.840.1.101.3.4.3.1": "dsa_sha224",
    "2.16.840.1.101.3.4.3.2": "dsa_sha256",
    "1.2.840.10045.4.1": "ecdsa_with_sha1",
    "1.2.840.10045.4.3.1": "ecdsa_with_sha224",
    "1.2.840.10045.4.3.2": "ecdsa_with_sha256",
    "1.2.840.10045.4.3.3": "ecdsa_with_sha384",
    "1.2.840.10045.4.3.4": "ecdsa_with_sha512",
    "1.3.14.3.2.29": "sha1WithRSAEncryption",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
}


EXT_OID_NAME_MAP = {
    "2.5.29.14": "subjectKeyIdentifier",
    "2.5.29.15": "keyUsage",
    "2.5.29.17": "subjectAltName",
    "2.5.29.18": "issuerAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.30": "nameConstraints",
    "2.5.29.31": "cRLDistributionPoints",
    "2.5.29.32": "certificatePolicies",
    "2.5.29.33": "policyMappings",
    "2.5.29.35": "authorityKeyIdentifier",
    "2.5.29.36": "policyConstraints",
    "2.5.29.37": "extendedKeyUsage",
    "2.5.29.54": "inhibitAnyPolicy",
    "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.5.5.7.1.11": "subjectInfoAccess",
    "2.5.29.9": "subjectDirectoryAttributes",
    "2.5.29.20": "cRLNumber",
    "2.5.29.21": "cRLReason",
    "2.5.29.27": "baseCRLNumber",
    "2.5.29.28": "issuingDistributionPoint",
    "2.5.29.29": "certificateIssuer",
    "2.5.29.46": "freshestCRL",
    "1.3.6.1.5.5.7.48.1.5": "ocspNonce",
}


EXT_KEY_USAGE_OID_MAP = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.5": "ipsecEndSystem",
    "1.3.6.1.5.5.7.3.6": "ipsecTunnel",
    "1.3.6.1.5.5.7.3.7": "ipsecUser",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "ocspSigning",
    "1.3.6.1.5.5.7.3.10": "dvcs",
    "1.3.6.1.5.5.7.3.11": "sbgpCertAAServerAuth",
    "1.3.6.1.5.5.7.3.12": "scvpResponder",
    "1.3.6.1.5.5.7.3.13": "pkixTLSClientAuth",
    "1.3.6.1.5.5.7.3.14": "pkixTLSServerAuth",
    "1.3.6.1.5.5.7.3.15": "pkixTLSWebClientAuth",
    "1.3.6.1.5.5.7.3.16": "pkixTLSSmartCardLogon",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}


NAME_CONSTRAINTS_GENERAL_NAMES = {
    0: "otherName",
    1: "rfc822Name",
    2: "dNSName",
    3: "x400Address",
    4: "directoryName",
    5: "ediPartyName",
    6: "uniformResourceIdentifier",
    7: "iPAddress",
    8: "registeredID",
}


def load_certificate(data: str, cert_format: CertificateFormat) -> x509.Certificate:
    if cert_format == CertificateFormat.PEM:
        if isinstance(data, str):
            data_bytes = data.encode('utf-8')
        else:
            data_bytes = data
        return x509.load_pem_x509_certificate(data_bytes, default_backend())
    else:
        if isinstance(data, str):
            try:
                data_bytes = base64.b64decode(data)
            except Exception:
                data_bytes = binascii.unhexlify(data)
        else:
            data_bytes = data
        return x509.load_der_x509_certificate(data_bytes, default_backend())


def _name_to_dict(name: x509.Name) -> Dict[str, str]:
    result = {}
    for attr in name:
        oid_str = attr.oid.dotted_string
        key = OID_NAME_MAP.get(oid_str, oid_str)
        if key in result:
            result[key] = result[key] + ", " + attr.value
        else:
            result[key] = attr.value
    return result


def _get_sig_algo_name(oid_str: str) -> str:
    return SIG_ALGO_OID_MAP.get(oid_str, oid_str)


def _get_ext_name(oid_str: str) -> str:
    return EXT_OID_NAME_MAP.get(oid_str, oid_str)


def _parse_public_key(cert: x509.Certificate) -> PublicKeyInfo:
    pub_key = cert.public_key()
    pub_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('ascii')

    key_info = PublicKeyInfo(
        algorithm="",
        key_size_bits=0,
        public_bytes=pub_bytes
    )

    if isinstance(pub_key, rsa.RSAPublicKey):
        key_info.algorithm = "RSA"
        key_info.key_size_bits = pub_key.key_size
        numbers = pub_key.public_numbers()
        key_info.exponent = hex(numbers.e)
        key_info.modulus = format(numbers.n, 'x')

    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        key_info.algorithm = "EC"
        key_info.key_size_bits = pub_key.key_size
        key_info.curve_name = pub_key.curve.name

    elif isinstance(pub_key, dsa.DSAPublicKey):
        key_info.algorithm = "DSA"
        key_info.key_size_bits = pub_key.key_size

    elif hasattr(pub_key, 'curve') and hasattr(pub_key.curve, 'name'):
        if pub_key.curve.name == 'ed25519':
            key_info.algorithm = "Ed25519"
            key_info.key_size_bits = 256
        elif pub_key.curve.name == 'ed448':
            key_info.algorithm = "Ed448"
            key_info.key_size_bits = 448

    else:
        key_info.algorithm = "Unknown"

    return key_info


def _serial_to_hex(serial: int) -> str:
    hex_str = format(serial, 'x')
    if len(hex_str) % 2 != 0:
        hex_str = '0' + hex_str
    return hex_str.upper()


def _format_serial(serial: int) -> str:
    return str(serial)


def _parse_basic_constraints(ext: x509.Extension) -> BasicConstraints:
    bc = ext.value
    return BasicConstraints(
        is_ca=bc.ca,
        path_length_constraint=bc.path_length
    )


def _parse_key_usage(ext: x509.Extension) -> KeyUsage:
    ku = ext.value
    return KeyUsage(
        digital_signature=ku.digital_signature,
        content_commitment=ku.content_commitment,
        key_encipherment=ku.key_encipherment,
        data_encipherment=ku.data_encipherment,
        key_agreement=ku.key_agreement,
        key_cert_sign=ku.key_cert_sign,
        crl_sign=ku.crl_sign,
        encipher_only=ku.encipher_only,
        decipher_only=ku.decipher_only
    )


def _parse_ext_key_usage(ext: x509.Extension) -> List[str]:
    eku = ext.value
    return [
        EXT_KEY_USAGE_OID_MAP.get(oid.dotted_string, oid.dotted_string)
        for oid in eku
    ]


def _parse_subject_alt_name(ext: x509.Extension) -> SubjectAlternativeName:
    san = ext.value
    result = SubjectAlternativeName()
    for gn in san:
        if isinstance(gn, x509.DNSName):
            result.dns_names.append(gn.value)
        elif isinstance(gn, x509.IPAddress):
            result.ip_addresses.append(str(gn.value))
        elif isinstance(gn, x509.RFC822Name):
            result.emails.append(gn.value)
        elif isinstance(gn, x509.UniformResourceIdentifier):
            result.uris.append(gn.value)
    return result


def _parse_crl_distribution_points(ext: x509.Extension) -> List[CRLDistributionPoint]:
    cdp = ext.value
    result = []
    for dp in cdp:
        dp_entry = CRLDistributionPoint()
        if dp.full_name:
            for name in dp.full_name:
                if isinstance(name, x509.UniformResourceIdentifier):
                    dp_entry.urls.append(name.value)
        result.append(dp_entry)
    return result


def _parse_authority_info_access(ext: x509.Extension) -> List[str]:
    aia = ext.value
    ocsp_urls = []
    for ad in aia:
        if ad.access_method.dotted_string == "1.3.6.1.5.5.7.48.1":
            if isinstance(ad.access_location, x509.UniformResourceIdentifier):
                ocsp_urls.append(ad.access_location.value)
    return ocsp_urls


def _parse_name_constraints(ext: x509.Extension) -> tuple[List[str], List[str]]:
    nc = ext.value
    permitted = []
    excluded = []

    if nc.permitted_subtrees:
        for subtree in nc.permitted_subtrees:
            gn = subtree.general_name
            if isinstance(gn, x509.DNSName):
                permitted.append(f"DNS:{gn.value}")
            elif isinstance(gn, x509.IPAddress):
                permitted.append(f"IP:{gn.value}")
            elif isinstance(gn, x509.RFC822Name):
                permitted.append(f"EMAIL:{gn.value}")
            elif isinstance(gn, x509.UniformResourceIdentifier):
                permitted.append(f"URI:{gn.value}")
            elif isinstance(gn, x509.DirectoryName):
                dn_str = ", ".join([f"{OID_NAME_MAP.get(a.oid.dotted_string, a.oid.dotted_string)}={a.value}" for a in gn.value])
                permitted.append(f"DIR:{dn_str}")

    if nc.excluded_subtrees:
        for subtree in nc.excluded_subtrees:
            gn = subtree.general_name
            if isinstance(gn, x509.DNSName):
                excluded.append(f"DNS:{gn.value}")
            elif isinstance(gn, x509.IPAddress):
                excluded.append(f"IP:{gn.value}")
            elif isinstance(gn, x509.RFC822Name):
                excluded.append(f"EMAIL:{gn.value}")
            elif isinstance(gn, x509.UniformResourceIdentifier):
                excluded.append(f"URI:{gn.value}")

    return permitted, excluded


def _parse_extension_value(ext: x509.Extension, cert: x509.Certificate) -> Any:
    oid_str = ext.oid.dotted_string

    if oid_str == "2.5.29.19":
        bc = _parse_basic_constraints(ext)
        return {"is_ca": bc.is_ca, "path_length_constraint": bc.path_length_constraint}

    elif oid_str == "2.5.29.15":
        ku = _parse_key_usage(ext)
        return ku.model_dump()

    elif oid_str == "2.5.29.37":
        return _parse_ext_key_usage(ext)

    elif oid_str == "2.5.29.17":
        san = _parse_subject_alt_name(ext)
        return san.model_dump()

    elif oid_str == "2.5.29.31":
        cdps = _parse_crl_distribution_points(ext)
        return [c.model_dump() for c in cdps]

    elif oid_str == "1.3.6.1.5.5.7.1.1":
        return {"ocsp_responders": _parse_authority_info_access(ext)}

    elif oid_str == "2.5.29.30":
        permitted, excluded = _parse_name_constraints(ext)
        return {"permitted": permitted, "excluded": excluded}

    elif oid_str == "2.5.29.14":
        ski = ext.value
        return ski.digest.hex()

    elif oid_str == "2.5.29.35":
        aki = ext.value
        result = {}
        if aki.key_identifier:
            result["key_identifier"] = aki.key_identifier.hex()
        if aki.authority_cert_serial_number:
            result["serial_number"] = str(aki.authority_cert_serial_number)
        return result

    else:
        try:
            raw_bytes = ext.public_bytes()
            return base64.b64encode(raw_bytes).decode('ascii')
        except Exception:
            return str(ext.value)


def parse_certificate(data: str, cert_format: CertificateFormat = CertificateFormat.PEM) -> ParsedCertificate:
    cert = load_certificate(data, cert_format)

    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    validity_days = (not_after - not_before).days
    remaining_days = (not_after - now).days

    public_key = _parse_public_key(cert)

    extensions: List[Extension] = []
    basic_constraints: Optional[BasicConstraints] = None
    key_usage: Optional[KeyUsage] = None
    ext_key_usage: List[str] = []
    subject_alt_name: Optional[SubjectAlternativeName] = None
    crl_distribution_points: List[CRLDistributionPoint] = []
    ocsp_responders: List[str] = []
    name_constraints_permitted: List[str] = []
    name_constraints_excluded: List[str] = []

    for ext in cert.extensions:
        oid_str = ext.oid.dotted_string
        ext_name = _get_ext_name(oid_str)
        ext_value = _parse_extension_value(ext, cert)

        extensions.append(Extension(
            oid=oid_str,
            name=ext_name,
            critical=ext.critical,
            value=ext_value
        ))

        if oid_str == "2.5.29.19":
            basic_constraints = _parse_basic_constraints(ext)
        elif oid_str == "2.5.29.15":
            key_usage = _parse_key_usage(ext)
        elif oid_str == "2.5.29.37":
            ext_key_usage = _parse_ext_key_usage(ext)
        elif oid_str == "2.5.29.17":
            subject_alt_name = _parse_subject_alt_name(ext)
        elif oid_str == "2.5.29.31":
            crl_distribution_points = _parse_crl_distribution_points(ext)
        elif oid_str == "1.3.6.1.5.5.7.1.1":
            ocsp_responders = _parse_authority_info_access(ext)
        elif oid_str == "2.5.29.30":
            name_constraints_permitted, name_constraints_excluded = _parse_name_constraints(ext)

    fingerprint_sha1 = cert.fingerprint(hashes.SHA1()).hex().upper()
    fingerprint_sha256 = cert.fingerprint(hashes.SHA256()).hex().upper()
    signature = cert.signature.hex().upper()

    sig_algo_oid = cert.signature_algorithm_oid.dotted_string

    return ParsedCertificate(
        version=cert.version.value,
        serial_number=_format_serial(cert.serial_number),
        serial_number_hex=_serial_to_hex(cert.serial_number),
        signature_algorithm=_get_sig_algo_name(sig_algo_oid),
        signature_algorithm_oid=sig_algo_oid,
        issuer=_name_to_dict(cert.issuer),
        subject=_name_to_dict(cert.subject),
        not_before=not_before,
        not_after=not_after,
        validity_days=validity_days,
        remaining_days=remaining_days,
        public_key=public_key,
        extensions=extensions,
        basic_constraints=basic_constraints,
        key_usage=key_usage,
        ext_key_usage=ext_key_usage,
        subject_alt_name=subject_alt_name,
        crl_distribution_points=crl_distribution_points,
        ocsp_responders=ocsp_responders,
        name_constraints_permitted=name_constraints_permitted,
        name_constraints_excluded=name_constraints_excluded,
        fingerprint_sha1=fingerprint_sha1,
        fingerprint_sha256=fingerprint_sha256,
        signature=signature,
    )


def cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(
        encoding=serialization.Encoding.PEM,
    ).decode('ascii')


def get_cert_subject_key_identifier(cert: x509.Certificate) -> Optional[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER)
        return ext.value.digest.hex()
    except x509.ExtensionNotFound:
        return None


def get_cert_authority_key_identifier(cert: x509.Certificate) -> Optional[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
        if ext.value.key_identifier:
            return ext.value.key_identifier.hex()
    except x509.ExtensionNotFound:
        pass
    return None


def name_to_string(name: x509.Name) -> str:
    return ", ".join([f"{OID_NAME_MAP.get(a.oid.dotted_string, a.oid.dotted_string)}={a.value}" for a in name])
