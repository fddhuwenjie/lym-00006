from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timezone, timedelta
from typing import List, Tuple, Dict, Optional
import uuid

from .models import TestCertificateInfo
from .revocation_checker import add_revoked_certificate, init_mock_revocation_data


def generate_rsa_key(key_size: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )


def generate_ec_key(curve_name: str = "secp256r1") -> ec.EllipticCurvePrivateKey:
    curve_map = {
        "secp256r1": ec.SECP256R1(),
        "secp384r1": ec.SECP384R1(),
        "secp521r1": ec.SECP521R1(),
        "secp192r1": ec.SECP192R1(),
    }
    curve = curve_map.get(curve_name, ec.SECP256R1())
    return ec.generate_private_key(curve, default_backend())


def generate_serial() -> int:
    return int(uuid.uuid4().int >> 64)


def build_subject(**kwargs) -> x509.Name:
    attrs = []
    oid_map = {
        "commonName": NameOID.COMMON_NAME,
        "countryName": NameOID.COUNTRY_NAME,
        "organizationName": NameOID.ORGANIZATION_NAME,
        "organizationalUnitName": NameOID.ORGANIZATIONAL_UNIT_NAME,
        "localityName": NameOID.LOCALITY_NAME,
        "stateOrProvinceName": NameOID.STATE_OR_PROVINCE_NAME,
        "emailAddress": NameOID.EMAIL_ADDRESS,
    }
    for key, value in kwargs.items():
        if key in oid_map:
            attrs.append(x509.NameAttribute(oid_map[key], value))
    return x509.Name(attrs)


def sign_certificate(
    builder: x509.CertificateBuilder,
    issuer_private_key,
    signature_algorithm: str = "sha256"
) -> x509.Certificate:
    algo_map = {
        "sha1": hashes.SHA1(),
        "sha224": hashes.SHA224(),
        "sha256": hashes.SHA256(),
        "sha384": hashes.SHA384(),
        "sha512": hashes.SHA512(),
        "md5": hashes.MD5(),
    }
    algo = algo_map.get(signature_algorithm, hashes.SHA256())
    return builder.sign(
        private_key=issuer_private_key,
        algorithm=algo,
        backend=default_backend()
    )


def create_root_ca(
    subject_kwargs: Dict[str, str],
    not_before: datetime,
    not_after: datetime,
    key_size: int = 4096,
    signature_algorithm: str = "sha256"
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    private_key = generate_rsa_key(key_size)
    public_key = private_key.public_key()

    subject = build_subject(**subject_kwargs)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(generate_serial())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False,
        )
    )

    cert = sign_certificate(builder, private_key, signature_algorithm)
    return cert, private_key


def create_intermediate_ca(
    subject_kwargs: Dict[str, str],
    issuer_cert: x509.Certificate,
    issuer_private_key,
    not_before: datetime,
    not_after: datetime,
    path_length: Optional[int] = 0,
    key_size: int = 2048,
    signature_algorithm: str = "sha256"
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    private_key = generate_rsa_key(key_size)
    public_key = private_key.public_key()

    subject = build_subject(**subject_kwargs)
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private_key.public_key())

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(public_key)
        .serial_number(generate_serial())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=path_length),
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(aki, critical=False)
        .add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[
                        x509.UniformResourceIdentifier("http://crl.test-intermediate.example.com/intermediate.crl")
                    ],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess([
                x509.AccessDescription(
                    x509.oid.AuthorityInformationAccessOID.OCSP,
                    x509.UniformResourceIdentifier("http://ocsp.test-intermediate.example.com/")
                )
            ]),
            critical=False,
        )
    )

    cert = sign_certificate(builder, issuer_private_key, signature_algorithm)
    return cert, private_key


def create_leaf_certificate(
    subject_kwargs: Dict[str, str],
    issuer_cert: x509.Certificate,
    issuer_private_key,
    not_before: datetime,
    not_after: datetime,
    dns_names: List[str] = None,
    ip_addresses: List[str] = None,
    key_size: int = 2048,
    signature_algorithm: str = "sha256",
    serial_number: Optional[int] = None,
    is_ca: bool = False,
    name_constraints_permitted: Optional[List[str]] = None,
    name_constraints_excluded: Optional[List[str]] = None,
) -> Tuple[x509.Certificate, rsa.RSAPrivateKey]:
    private_key = generate_rsa_key(key_size)
    public_key = private_key.public_key()

    subject = build_subject(**subject_kwargs)
    aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private_key.public_key())

    serial = serial_number if serial_number else generate_serial()

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=None),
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
            x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH,
                ExtendedKeyUsageOID.CLIENT_AUTH,
            ]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(aki, critical=False)
        .add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[
                        x509.UniformResourceIdentifier("http://crl.test-intermediate.example.com/intermediate.crl")
                    ],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None,
                )
            ]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess([
                x509.AccessDescription(
                    x509.oid.AuthorityInformationAccessOID.OCSP,
                    x509.UniformResourceIdentifier("http://ocsp.test-intermediate.example.com/")
                )
            ]),
            critical=False,
        )
    )

    san_list = []
    if dns_names:
        for dns in dns_names:
            san_list.append(x509.DNSName(dns))
    if ip_addresses:
        for ip in ip_addresses:
            san_list.append(x509.IPAddress(ip))

    if san_list:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )

    if name_constraints_permitted or name_constraints_excluded:
        permitted = []
        excluded = []
        if name_constraints_permitted:
            for nc in name_constraints_permitted:
                if nc.startswith("DNS:"):
                    permitted.append(x509.NameConstraint(
                        x509.DNSName(nc[4:]),
                        x509.NameConstraintType.PERMITTED,
                        minimum=None,
                        maximum=None,
                    ))
        if name_constraints_excluded:
            for nc in name_constraints_excluded:
                if nc.startswith("DNS:"):
                    excluded.append(x509.NameConstraint(
                        x509.DNSName(nc[4:]),
                        x509.NameConstraintType.EXCLUDED,
                        minimum=None,
                        maximum=None,
                    ))
        if permitted or excluded:
            builder = builder.add_extension(
                x509.NameConstraints(
                    permitted_subtrees=permitted if permitted else None,
                    excluded_subtrees=excluded if excluded else None,
                ),
                critical=True,
            )

    cert = sign_certificate(builder, issuer_private_key, signature_algorithm)
    return cert, private_key


def cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(
        encoding=serialization.Encoding.PEM,
    ).decode('ascii')


def key_to_pem(private_key) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('ascii')


test_certificates: List[TestCertificateInfo] = []


def generate_all_test_certificates() -> List[TestCertificateInfo]:
    global test_certificates
    test_certificates.clear()
    init_mock_revocation_data()

    now = datetime.now(timezone.utc)

    root_subject = {
        "commonName": "Test Root CA",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    root_cert, root_key = create_root_ca(
        root_subject,
        now - timedelta(days=365),
        now + timedelta(days=3650),
        key_size=4096,
        signature_algorithm="sha256"
    )

    intermediate_subject = {
        "commonName": "Test Intermediate CA",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    intermediate_cert, intermediate_key = create_intermediate_ca(
        intermediate_subject,
        root_cert,
        root_key,
        now - timedelta(days=180),
        now + timedelta(days=1825),
        path_length=0,
        key_size=2048,
        signature_algorithm="sha256"
    )

    cert_1_leaf_subject = {
        "commonName": "valid.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_1, key_1 = create_leaf_certificate(
        cert_1_leaf_subject,
        intermediate_cert,
        intermediate_key,
        now - timedelta(days=1),
        now + timedelta(days=365),
        dns_names=["valid.example.com", "www.valid.example.com"],
        key_size=2048,
        signature_algorithm="sha256"
    )
    chain_1 = cert_to_pem(cert_1) + cert_to_pem(intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-001-normal-chain",
        name="正常证书链",
        description="完整有效的证书链，包含叶子证书、中间CA和根CA",
        scenario="normal_chain",
        certificate_pem=cert_to_pem(cert_1),
        private_key_pem=key_to_pem(key_1),
        chain_pem=chain_1,
        expected_verification_result="valid"
    ))

    cert_2_leaf_subject = {
        "commonName": "expired.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_2, key_2 = create_leaf_certificate(
        cert_2_leaf_subject,
        intermediate_cert,
        intermediate_key,
        now - timedelta(days=400),
        now - timedelta(days=30),
        dns_names=["expired.example.com"],
        key_size=2048,
        signature_algorithm="sha256"
    )
    chain_2 = cert_to_pem(cert_2) + cert_to_pem(intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-002-expired",
        name="已过期证书",
        description="证书已超过有效期30天",
        scenario="expired",
        certificate_pem=cert_to_pem(cert_2),
        private_key_pem=key_to_pem(key_2),
        chain_pem=chain_2,
        expected_verification_result="invalid_expired"
    ))

    cert_3_leaf_subject = {
        "commonName": "sha1-signed.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_3, key_3 = create_leaf_certificate(
        cert_3_leaf_subject,
        intermediate_cert,
        intermediate_key,
        now - timedelta(days=1),
        now + timedelta(days=365),
        dns_names=["sha1-signed.example.com"],
        key_size=2048,
        signature_algorithm="sha1"
    )
    chain_3 = cert_to_pem(cert_3) + cert_to_pem(intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-003-obsolete-sig",
        name="过时签名算法证书",
        description="使用 SHA1 签名算法，已被认为不安全",
        scenario="obsolete_signature",
        certificate_pem=cert_to_pem(cert_3),
        private_key_pem=key_to_pem(key_3),
        chain_pem=chain_3,
        expected_verification_result="valid_but_obsolete"
    ))

    revoked_serial = 12345678901234567890123456789012345678
    cert_4_leaf_subject = {
        "commonName": "revoked.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_4, key_4 = create_leaf_certificate(
        cert_4_leaf_subject,
        intermediate_cert,
        intermediate_key,
        now - timedelta(days=1),
        now + timedelta(days=365),
        dns_names=["revoked.example.com"],
        key_size=2048,
        signature_algorithm="sha256",
        serial_number=revoked_serial
    )
    add_revoked_certificate(
        "Test Intermediate CA",
        revoked_serial,
        revocation_reason="key_compromise",
        revocation_date=now - timedelta(days=7)
    )
    chain_4 = cert_to_pem(cert_4) + cert_to_pem(intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-004-revoked",
        name="已吊销证书",
        description="证书已被 CRL 和 OCSP 标记为吊销（密钥泄露）",
        scenario="revoked",
        certificate_pem=cert_to_pem(cert_4),
        private_key_pem=key_to_pem(key_4),
        chain_pem=chain_4,
        expected_verification_result="invalid_revoked"
    ))

    nc_intermediate_subject = {
        "commonName": "Test NC Intermediate CA",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    nc_intermediate_cert, nc_intermediate_key = create_intermediate_ca(
        nc_intermediate_subject,
        root_cert,
        root_key,
        now - timedelta(days=180),
        now + timedelta(days=1825),
        path_length=0,
        key_size=2048,
        signature_algorithm="sha256"
    )

    cert_5_leaf_subject = {
        "commonName": "bad-domain.evil.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_5, key_5 = create_leaf_certificate(
        cert_5_leaf_subject,
        nc_intermediate_cert,
        nc_intermediate_key,
        now - timedelta(days=1),
        now + timedelta(days=365),
        dns_names=["bad-domain.evil.com", "www.bad-domain.evil.com"],
        key_size=2048,
        signature_algorithm="sha256",
        name_constraints_permitted=["DNS:good-domain.com"]
    )
    chain_5 = cert_to_pem(cert_5) + cert_to_pem(nc_intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-005-name-constraint-violation",
        name="名称约束违规证书",
        description="中间 CA 限制只能颁发 good-domain.com 的证书，但叶子证书用于 evil.com",
        scenario="name_constraint_violation",
        certificate_pem=cert_to_pem(cert_5),
        private_key_pem=key_to_pem(key_5),
        chain_pem=chain_5,
        expected_verification_result="invalid_name_constraint"
    ))

    cert_6_leaf_subject = {
        "commonName": "weak-rsa.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_6, key_6 = create_leaf_certificate(
        cert_6_leaf_subject,
        intermediate_cert,
        intermediate_key,
        now - timedelta(days=1),
        now + timedelta(days=30),
        dns_names=["weak-rsa.example.com"],
        key_size=1024,
        signature_algorithm="sha256"
    )
    chain_6 = cert_to_pem(cert_6) + cert_to_pem(intermediate_cert) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-006-weak-key-expiring-soon",
        name="弱密钥即将过期证书",
        description="使用 1024 位 RSA 密钥，且将在 30 天内过期",
        scenario="weak_key_expiring_soon",
        certificate_pem=cert_to_pem(cert_6),
        private_key_pem=key_to_pem(key_6),
        chain_pem=chain_6,
        expected_verification_result="valid_but_weak"
    ))

    intermediate_subject_pl = {
        "commonName": "Test PL Intermediate CA",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    intermediate_cert_pl, intermediate_key_pl = create_intermediate_ca(
        intermediate_subject_pl,
        root_cert,
        root_key,
        now - timedelta(days=180),
        now + timedelta(days=1825),
        path_length=0,
        key_size=2048,
        signature_algorithm="sha256"
    )
    cert_7_leaf_subject = {
        "commonName": "www.example.com",
        "organizationName": "Test Org",
        "countryName": "CN",
    }
    cert_7, key_7 = create_leaf_certificate(
        cert_7_leaf_subject,
        intermediate_cert_pl,
        intermediate_key_pl,
        now - timedelta(days=1),
        now + timedelta(days=365),
        dns_names=["www.example.com"],
        key_size=2048,
        signature_algorithm="sha256"
    )
    chain_7 = cert_to_pem(cert_7) + cert_to_pem(intermediate_cert_pl) + cert_to_pem(root_cert)
    test_certificates.append(TestCertificateInfo(
        id="test-007-long-validity",
        name="长有效期证书",
        description="有效期超过 365 天的证书",
        scenario="long_validity",
        certificate_pem=cert_to_pem(cert_7),
        private_key_pem=key_to_pem(key_7),
        chain_pem=chain_7,
        expected_verification_result="valid"
    ))

    return test_certificates


def get_test_certificates() -> List[TestCertificateInfo]:
    if not test_certificates:
        generate_all_test_certificates()
    return test_certificates


def get_test_certificate_by_id(cert_id: str) -> Optional[TestCertificateInfo]:
    certs = get_test_certificates()
    for cert in certs:
        if cert.id == cert_id:
            return cert
    return None
