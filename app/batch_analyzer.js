const { parseCertificate, loadCertificate, parseCrlDistributionPoints, parseAuthorityInfoAccess } = require('./cert_parser');
const { checkRevocation } = require('./revocation_checker');
const { KeyStrength, OBSOLETE_SIGNATURE_ALGORITHMS, RevocationStatus } = require('./constants');
const { bigIntToString } = require('./utils');
const { verifyEmbeddedSCTs } = require('./sct_parser');

function assessKeyStrength(algorithm, keySize, curveName = null) {
  const algo = algorithm.toUpperCase();

  if (algo === 'RSA') {
    if (keySize < 2048) {
      return KeyStrength.WEAK;
    } else if (keySize < 3072) {
      return KeyStrength.MODERATE;
    } else if (keySize < 4096) {
      return KeyStrength.STRONG;
    } else {
      return KeyStrength.EXCELLENT;
    }
  } else if (algo === 'EC') {
    if (curveName) {
      const curveLower = curveName.toLowerCase();
      if (curveLower.includes('p256') || curveLower.includes('prime256v1') || curveLower.includes('secp256r1')) {
        return KeyStrength.STRONG;
      } else if (curveLower.includes('p384')) {
        return KeyStrength.EXCELLENT;
      } else if (curveLower.includes('p521')) {
        return KeyStrength.EXCELLENT;
      } else if (curveLower.includes('secp192') || curveLower.includes('secp224')) {
        return KeyStrength.MODERATE;
      } else if (curveLower.includes('secp160')) {
        return KeyStrength.WEAK;
      }
    }
    if (keySize < 224) {
      return KeyStrength.WEAK;
    } else if (keySize < 256) {
      return KeyStrength.MODERATE;
    } else if (keySize < 384) {
      return KeyStrength.STRONG;
    } else {
      return KeyStrength.EXCELLENT;
    }
  } else if (algo === 'DSA') {
    if (keySize < 2048) {
      return KeyStrength.WEAK;
    } else if (keySize < 3072) {
      return KeyStrength.MODERATE;
    } else {
      return KeyStrength.STRONG;
    }
  } else if (algo === 'ED25519') {
    return KeyStrength.STRONG;
  } else if (algo === 'ED448') {
    return KeyStrength.EXCELLENT;
  }

  return KeyStrength.MODERATE;
}

function isSignatureObsolete(sigAlgo) {
  return OBSOLETE_SIGNATURE_ALGORITHMS.has(sigAlgo);
}

function calculateSecurityScore(analysis) {
  let score = 100;
  const issues = [];

  if (analysis.remaining_days < 0) {
    score -= 50;
    issues.push('证书已过期');
  } else if (analysis.remaining_days < 7) {
    score -= 30;
    issues.push(`证书将在 7 天内过期`);
  } else if (analysis.remaining_days < 30) {
    score -= 15;
    issues.push(`证书将在 30 天内过期`);
  }

  if (analysis.key_strength === KeyStrength.WEAK) {
    score -= 30;
    issues.push('密钥强度弱');
  } else if (analysis.key_strength === KeyStrength.MODERATE) {
    score -= 10;
    issues.push('密钥强度中等');
  }

  if (analysis.is_signature_algo_obsolete) {
    score -= 25;
    issues.push(`使用过时的签名算法: ${analysis.signature_algorithm}`);
  }

  if (analysis.basic_constraints_ca !== null && analysis.basic_constraints_ca !== undefined) {
    if (analysis.basic_constraints_ca && !analysis.has_key_usage) {
      score -= 15;
      issues.push('CA 证书缺少 keyUsage 扩展');
    }
  }

  if (!analysis.has_san) {
    score -= 10;
    issues.push('缺少 subjectAltName 扩展');
  }

  if (!analysis.has_key_usage) {
    score -= 5;
    issues.push('缺少 keyUsage 扩展');
  }

  if (!analysis.crl_available) {
    score -= 5;
    issues.push('缺少 CRL 分发点');
  }

  if (!analysis.ocsp_available) {
    score -= 3;
    issues.push('缺少 OCSP 响应器');
  }

  score = Math.max(0, Math.min(100, score));

  let level;
  if (score >= 90) {
    level = '优秀';
  } else if (score >= 70) {
    level = '良好';
  } else if (score >= 50) {
    level = '中等';
  } else if (score >= 30) {
    level = '较差';
  } else {
    level = '危险';
  }

  return [score, level, issues];
}

function analyzeCertificate(parsed, expiringDaysThreshold = 30) {
  const keyStrength = assessKeyStrength(
    parsed.public_key.algorithm,
    parsed.public_key.key_size_bits,
    parsed.public_key.curve_name
  );

  const isSigObsolete = isSignatureObsolete(parsed.signature_algorithm);

  const crlAvailable = parsed.crl_distribution_points && parsed.crl_distribution_points.length > 0;
  const ocspAvailable = parsed.ocsp_responders && parsed.ocsp_responders.length > 0;

  const hasSan = parsed.subject_alt_name && (
    (parsed.subject_alt_name.dns_names && parsed.subject_alt_name.dns_names.length > 0) ||
    (parsed.subject_alt_name.ip_addresses && parsed.subject_alt_name.ip_addresses.length > 0)
  );

  const analysis = {
    serial_number: parsed.serial_number,
    subject: parsed.subject.commonName || JSON.stringify(parsed.subject),
    issuer: parsed.issuer.commonName || JSON.stringify(parsed.issuer),
    remaining_days: parsed.remaining_days,
    is_expiring_soon: parsed.remaining_days <= expiringDaysThreshold && parsed.remaining_days > 0,
    expiring_days_threshold: expiringDaysThreshold,
    key_strength: keyStrength,
    key_size_bits: parsed.public_key.key_size_bits,
    signature_algorithm: parsed.signature_algorithm,
    is_signature_algo_obsolete: isSigObsolete,
    basic_constraints_ca: parsed.basic_constraints ? parsed.basic_constraints.is_ca : null,
    has_key_usage: parsed.key_usage !== null && parsed.key_usage !== undefined,
    has_san: hasSan,
    crl_available: crlAvailable,
    ocsp_available: ocspAvailable,
    security_score: 0,
    security_level: '',
    issues: [],
  };

  const [score, level, issues] = calculateSecurityScore(analysis);
  analysis.security_score = score;
  analysis.security_level = level;
  analysis.issues = issues;

  return analysis;
}

function analyzeCertificates(certificatesData, format = 'pem', expiringDaysThreshold = 30, checkRevocationStatus = false, checkSCT = true) {
  const analyses = [];
  const summary = {
    total: 0,
    expired: 0,
    expiring_soon: 0,
    weak_key: 0,
    obsolete_signature: 0,
    revoked: 0,
    score_excellent: 0,
    score_good: 0,
    score_medium: 0,
    score_poor: 0,
    score_dangerous: 0,
    with_scts: 0,
    locally_verified_scts: 0,
  };

  for (const certData of certificatesData) {
    let parsed;
    try {
      parsed = parseCertificate(certData, format);
    } catch (e) {
      continue;
    }

    const analysis = analyzeCertificate(parsed, expiringDaysThreshold);

    if (checkSCT) {
      try {
        const sctResult = verifyEmbeddedSCTs(certData, format);
        analysis.embedded_scts = sctResult;

        if (sctResult.count > 0) {
          summary.with_scts++;
          const verifiedCount = sctResult.scts.filter(s => s.locally_verified === true).length;
          summary.locally_verified_scts += verifiedCount;
        }
      } catch (e) {
        analysis.embedded_scts = {
          count: 0,
          scts: [],
          error: e.message,
        };
      }
    } else {
      analysis.embedded_scts = {
        count: 0,
        scts: [],
      };
    }

    summary.total++;

    if (analysis.remaining_days < 0) {
      summary.expired++;
    } else if (analysis.is_expiring_soon) {
      summary.expiring_soon++;
    }

    if (analysis.key_strength === KeyStrength.WEAK) {
      summary.weak_key++;
    }

    if (analysis.is_signature_algo_obsolete) {
      summary.obsolete_signature++;
    }

    if (checkRevocationStatus) {
      try {
        const cert = loadCertificate(certData, format);
        let crlUrls = [];
        let ocspUrls = [];

        try {
          const cdpExt = cert.getExtension('cRLDistributionPoints');
          if (cdpExt) {
            const cdps = parseCrlDistributionPoints(cdpExt);
            for (const cdp of cdps) {
              if (cdp.urls) {
                crlUrls = crlUrls.concat(cdp.urls);
              }
            }
          }
        } catch (e) {}

        try {
          const aiaExt = cert.getExtension('authorityInfoAccess');
          if (aiaExt) {
            ocspUrls = parseAuthorityInfoAccess(aiaExt);
          }
        } catch (e) {}

        const revocationResult = checkRevocation(cert, crlUrls, ocspUrls, true);
        if (revocationResult.status === RevocationStatus.REVOKED) {
          summary.revoked++;
          analysis.issues.push('证书已被吊销');
          analysis.security_score = Math.max(0, analysis.security_score - 40);

          if (analysis.security_score >= 90) {
            analysis.security_level = '优秀';
          } else if (analysis.security_score >= 70) {
            analysis.security_level = '良好';
          } else if (analysis.security_score >= 50) {
            analysis.security_level = '中等';
          } else if (analysis.security_score >= 30) {
            analysis.security_level = '较差';
          } else {
            analysis.security_level = '危险';
          }
        }
      } catch (e) {}
    }

    if (analysis.security_score >= 90) {
      summary.score_excellent++;
    } else if (analysis.security_score >= 70) {
      summary.score_good++;
    } else if (analysis.security_score >= 50) {
      summary.score_medium++;
    } else if (analysis.security_score >= 30) {
      summary.score_poor++;
    } else {
      summary.score_dangerous++;
    }

    analyses.push(analysis);
  }

  const total = analyses.length;
  const avgScore = total > 0 ? analyses.reduce((sum, a) => sum + a.security_score, 0) / total : 0;

  let overall;
  if (avgScore >= 80) {
    overall = '低风险';
  } else if (avgScore >= 60) {
    overall = '中风险';
  } else if (avgScore >= 40) {
    overall = '高风险';
  } else {
    overall = '严重风险';
  }

  return {
    total_certificates: total,
    average_score: Math.round(avgScore * 100) / 100,
    overall_risk_level: overall,
    certificates: analyses,
    summary: summary,
  };
}

module.exports = {
  analyzeCertificate,
  analyzeCertificates,
  assessKeyStrength,
  isSignatureObsolete,
  calculateSecurityScore,
};
