from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum


class CertificateFormat(str, Enum):
    PEM = "pem"
    DER = "der"


class KeyStrength(str, Enum):
    WEAK = "weak"
    MODERATE = "moderate"
    STRONG = "strong"
    EXCELLENT = "excellent"


class PublicKeyInfo(BaseModel):
    algorithm: str
    key_size_bits: int
    curve_name: Optional[str] = None
    exponent: Optional[str] = None
    modulus: Optional[str] = None
    public_bytes: str


class Extension(BaseModel):
    oid: str
    name: str
    critical: bool
    value: Any


class SubjectAlternativeName(BaseModel):
    dns_names: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    uris: List[str] = Field(default_factory=list)


class KeyUsage(BaseModel):
    digital_signature: bool = False
    content_commitment: bool = False
    key_encipherment: bool = False
    data_encipherment: bool = False
    key_agreement: bool = False
    key_cert_sign: bool = False
    crl_sign: bool = False
    encipher_only: bool = False
    decipher_only: bool = False


class BasicConstraints(BaseModel):
    is_ca: bool
    path_length_constraint: Optional[int] = None


class CRLDistributionPoint(BaseModel):
    urls: List[str] = Field(default_factory=list)


class ParsedCertificate(BaseModel):
    version: int
    serial_number: str
    serial_number_hex: str
    signature_algorithm: str
    signature_algorithm_oid: str
    issuer: Dict[str, str]
    subject: Dict[str, str]
    not_before: datetime
    not_after: datetime
    validity_days: int
    remaining_days: int
    public_key: PublicKeyInfo
    extensions: List[Extension]
    basic_constraints: Optional[BasicConstraints] = None
    key_usage: Optional[KeyUsage] = None
    ext_key_usage: List[str] = Field(default_factory=list)
    subject_alt_name: Optional[SubjectAlternativeName] = None
    crl_distribution_points: List[CRLDistributionPoint] = Field(default_factory=list)
    ocsp_responders: List[str] = Field(default_factory=list)
    name_constraints_permitted: List[str] = Field(default_factory=list)
    name_constraints_excluded: List[str] = Field(default_factory=list)
    fingerprint_sha1: str
    fingerprint_sha256: str
    signature: str


class ChainBuildRequest(BaseModel):
    leaf_certificate: str
    intermediate_certificates: List[str] = Field(default_factory=list)
    format: CertificateFormat = CertificateFormat.PEM


class ChainBuildResult(BaseModel):
    success: bool
    chain: List[ParsedCertificate] = Field(default_factory=list)
    missing_issuers: List[str] = Field(default_factory=list)
    ordered_issuer_subject: List[str] = Field(default_factory=list)


class VerificationStep(BaseModel):
    index: int
    subject: str
    issuer: str
    signature_valid: Optional[bool] = None
    signature_error: Optional[str] = None
    validity_valid: Optional[bool] = None
    validity_error: Optional[str] = None
    path_length_valid: Optional[bool] = None
    path_length_error: Optional[str] = None
    name_constraints_valid: Optional[bool] = None
    name_constraints_error: Optional[str] = None
    critical_extensions_valid: Optional[bool] = None
    critical_extensions_error: Optional[str] = None
    is_self_signed: bool
    all_checks_passed: bool


class ChainVerificationResult(BaseModel):
    success: bool
    steps: List[VerificationStep] = Field(default_factory=list)
    overall_error: Optional[str] = None


class RevocationStatus(str, Enum):
    GOOD = "good"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class RevocationCheckResult(BaseModel):
    status: RevocationStatus
    revoked_at: Optional[datetime] = None
    reason: Optional[str] = None
    check_method: Optional[str] = None
    raw_crl_entry: Optional[Dict[str, Any]] = None
    raw_ocsp_response: Optional[Dict[str, Any]] = None


class BatchCertAnalysis(BaseModel):
    serial_number: str
    subject: str
    issuer: str
    remaining_days: int
    is_expiring_soon: bool
    expiring_days_threshold: int
    key_strength: KeyStrength
    key_size_bits: int
    signature_algorithm: str
    is_signature_algo_obsolete: bool
    basic_constraints_ca: Optional[bool] = None
    has_key_usage: bool
    has_san: bool
    crl_available: bool
    ocsp_available: bool
    security_score: int
    security_level: str
    issues: List[str] = Field(default_factory=list)


class BatchAnalysisResult(BaseModel):
    total_certificates: int
    average_score: float
    overall_risk_level: str
    certificates: List[BatchCertAnalysis] = Field(default_factory=list)
    summary: Dict[str, int] = Field(default_factory=dict)


class TestCertificateInfo(BaseModel):
    id: str
    name: str
    description: str
    scenario: str
    certificate_pem: str
    private_key_pem: Optional[str] = None
    chain_pem: Optional[str] = None
    expected_verification_result: str


class TestCertificatesResponse(BaseModel):
    count: int
    certificates: List[TestCertificateInfo]
