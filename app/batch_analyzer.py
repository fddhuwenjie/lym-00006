from cryptography import x509
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple

from .models import (
    ParsedCertificate,
    BatchAnalysisResult,
    BatchCertAnalysis,
    KeyStrength,
    CertificateFormat,
    RevocationCheckResult,
    RevocationStatus,
)
from .cert_parser import (
    load_certificate,
    parse_certificate,
    _parse_crl_distribution_points,
    _parse_authority_info_access,
)
from .revocation_checker import check_revocation


OBSOLETE_SIGNATURE_ALGORITHMS = {
    "md2WithRSAEncryption",
    "md4WithRSAEncryption",
    "md5WithRSAEncryption",
    "sha1WithRSAEncryption",
    "sha1WithDSA",
    "ecdsa_with_sha1",
}


WEAK_KEY_SIZES = {
    "RSA": [1024],
    "DSA": [1024],
}


def assess_key_strength(algorithm: str, key_size: int, curve_name: Optional[str] = None) -> KeyStrength:
    algorithm = algorithm.upper()

    if algorithm == "RSA":
        if key_size < 2048:
            return KeyStrength.WEAK
        elif key_size < 3072:
            return KeyStrength.MODERATE
        elif key_size < 4096:
            return KeyStrength.STRONG
        else:
            return KeyStrength.EXCELLENT

    elif algorithm == "EC":
        if curve_name:
            curve_lower = curve_name.lower()
            if "p256" in curve_lower or "prime256v1" in curve_lower or "secp256r1" in curve_lower:
                return KeyStrength.STRONG
            elif "p384" in curve_lower:
                return KeyStrength.EXCELLENT
            elif "p521" in curve_lower:
                return KeyStrength.EXCELLENT
            elif "secp192" in curve_lower or "secp224" in curve_lower:
                return KeyStrength.MODERATE
            elif "secp160" in curve_lower:
                return KeyStrength.WEAK
        if key_size < 224:
            return KeyStrength.WEAK
        elif key_size < 256:
            return KeyStrength.MODERATE
        elif key_size < 384:
            return KeyStrength.STRONG
        else:
            return KeyStrength.EXCELLENT

    elif algorithm == "DSA":
        if key_size < 2048:
            return KeyStrength.WEAK
        elif key_size < 3072:
            return KeyStrength.MODERATE
        else:
            return KeyStrength.STRONG

    elif algorithm == "ED25519":
        return KeyStrength.STRONG

    elif algorithm == "ED448":
        return KeyStrength.EXCELLENT

    else:
        return KeyStrength.MODERATE


def is_signature_obsolete(sig_algo: str) -> bool:
    return sig_algo in OBSOLETE_SIGNATURE_ALGORITHMS


def calculate_security_score(analysis: BatchCertAnalysis) -> Tuple[int, str, List[str]]:
    score = 100
    issues: List[str] = []

    if analysis.remaining_days < 0:
        score -= 50
        issues.append("证书已过期")
    elif analysis.remaining_days < 7:
        score -= 30
        issues.append(f"证书将在 7 天内过期")
    elif analysis.remaining_days < 30:
        score -= 15
        issues.append(f"证书将在 30 天内过期")

    if analysis.key_strength == KeyStrength.WEAK:
        score -= 30
        issues.append(f"密钥强度弱")
    elif analysis.key_strength == KeyStrength.MODERATE:
        score -= 10
        issues.append(f"密钥强度中等")

    if analysis.is_signature_algo_obsolete:
        score -= 25
        issues.append(f"使用过时的签名算法: {analysis.signature_algorithm}")

    if analysis.basic_constraints_ca is not None:
        if analysis.basic_constraints_ca and not analysis.has_key_usage:
            score -= 15
            issues.append("CA 证书缺少 keyUsage 扩展")

    if not analysis.has_san:
        score -= 10
        issues.append("缺少 subjectAltName 扩展")

    if not analysis.has_key_usage:
        score -= 5
        issues.append("缺少 keyUsage 扩展")

    if not analysis.crl_available:
        pass
    else:
        score -= 5
        issues.append("缺少 CRL 分发点")

    if not analysis.ocsp_available:
        score -= 3
        issues.append("缺少 OCSP 响应器")

    score = max(0, min(100, score))

    if score >= 90:
        level = "优秀"
    elif score >= 70:
        level = "良好"
    elif score >= 50:
        level = "中等"
    elif score >= 30:
        level = "较差"
    else:
        level = "危险"

    return score, level, issues


def analyze_certificate(
    parsed: ParsedCertificate, expiring_days_threshold: int = 30) -> BatchCertAnalysis:
    key_strength = assess_key_strength(
        parsed.public_key.algorithm,
        parsed.public_key.key_size_bits,
        parsed.public_key.curve_name
    )

    is_sig_obsolete = is_signature_obsolete(parsed.signature_algorithm)

    crl_available = len(parsed.crl_distribution_points) > 0
    ocsp_available = len(parsed.ocsp_responders) > 0

    analysis = BatchCertAnalysis(
        serial_number=parsed.serial_number,
        subject=parsed.subject.get("commonName", str(parsed.subject)),
        issuer=parsed.issuer.get("commonName", str(parsed.issuer)),
        remaining_days=parsed.remaining_days,
        is_expiring_soon=parsed.remaining_days <= expiring_days_threshold and parsed.remaining_days > 0,
        expiring_days_threshold=expiring_days_threshold,
        key_strength=key_strength,
        key_size_bits=parsed.public_key.key_size_bits,
        signature_algorithm=parsed.signature_algorithm,
        is_signature_algo_obsolete=is_sig_obsolete,
        basic_constraints_ca=parsed.basic_constraints.is_ca if parsed.basic_constraints else None,
        has_key_usage=parsed.key_usage is not None,
        has_san=parsed.subject_alt_name is not None and (
            len(parsed.subject_alt_name.dns_names) > 0 or len(parsed.subject_alt_name.ip_addresses) > 0),
        crl_available=crl_available,
        ocsp_available=ocsp_available,
        security_score=0,
        security_level="",
        issues=[]
    )

    score, level, issues = calculate_security_score(analysis)
    analysis.security_score = score
    analysis.security_level = level
    analysis.issues = issues

    return analysis


def analyze_certificates(
    certificates_data: List[str],
    cert_format: CertificateFormat = CertificateFormat.PEM,
    expiring_days_threshold: int = 30,
    check_revocation_status: bool = False
) -> BatchAnalysisResult:
    analyses: List[BatchCertAnalysis] = []
    summary: Dict[str, int] = {
        "total": 0,
        "expired": 0,
        "expiring_soon": 0,
        "weak_key": 0,
        "obsolete_signature": 0,
        "revoked": 0,
        "score_excellent": 0,
        "score_good": 0,
        "score_medium": 0,
        "score_poor": 0,
        "score_dangerous": 0,
    }

    for cert_data in certificates_data:
        try:
            parsed = parse_certificate(cert_data, cert_format)
        except Exception as e:
            continue

        analysis = analyze_certificate(parsed, expiring_days_threshold)

        summary["total"] += 1

        if analysis.remaining_days < 0:
            summary["expired"] += 1
        elif analysis.is_expiring_soon:
            summary["expiring_soon"] += 1

        if analysis.key_strength == KeyStrength.WEAK:
            summary["weak_key"] += 1

        if analysis.is_signature_algo_obsolete:
            summary["obsolete_signature"] += 1

        if check_revocation_status:
            try:
                cert = load_certificate(cert_data, cert_format)
                crl_urls = []
                ocsp_urls = []
                try:
                    cdp_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.CRL_DISTRIBUTION_POINTS)
                    cdps = _parse_crl_distribution_points(cdp_ext)
                    for cdp in cdps:
                        crl_urls.extend(cdp.urls)
                except Exception:
                    pass

                try:
                    aia_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
                    ocsp_urls = _parse_authority_info_access(aia_ext)
                except Exception:
                    pass

                revocation_result = check_revocation(cert, crl_urls, ocsp_urls)
                if revocation_result.status == RevocationStatus.REVOKED:
                    summary["revoked"] += 1
                    analysis.issues.append("证书已被吊销")
                    analysis.security_score = max(0, analysis.security_score - 40)
            except Exception:
                pass

        if analysis.security_score >= 90:
            summary["score_excellent"] += 1
        elif analysis.security_score >= 70:
            summary["score_good"] += 1
        elif analysis.security_score >= 50:
            summary["score_medium"] += 1
        elif analysis.security_score >= 30:
            summary["score_poor"] += 1
        else:
            summary["score_dangerous"] += 1

        analyses.append(analysis)

    total = len(analyses)
    avg_score = sum(a.security_score for a in analyses) / total if total > 0 else 0

    if avg_score >= 80:
        overall = "低风险"
    elif avg_score >= 60:
        overall = "中风险"
    elif avg_score >= 40:
        overall = "高风险"
    else:
        overall = "严重风险"

    return BatchAnalysisResult(
        total_certificates=total,
        average_score=round(avg_score, 2),
        overall_risk_level=overall,
        certificates=analyses,
        summary=summary
    )
