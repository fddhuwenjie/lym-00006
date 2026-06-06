const { parseCertificate, loadCertificate } = require('./cert_parser');
const { assessKeyStrength, isSignatureObsolete } = require('./batch_analyzer');
const { getEmbeddedSCTs } = require('./sct_parser');
const { KeyStrength, OBSOLETE_SIGNATURE_ALGORITHMS } = require('./constants');
const { getDaysBetween } = require('./utils');

const RULE_STATUS = {
  PASS: 'pass',
  FAIL: 'fail',
  WARN: 'warn',
};

const RULE_SEVERITY = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
};

const RULE_TYPE = {
  MIN_KEY_LENGTH: 'min_key_length',
  SIGNATURE_ALGORITHM_WHITELIST: 'signature_algorithm_whitelist',
  MAX_VALIDITY_DAYS: 'max_validity_days',
  REQUIRES_SAN_DNS: 'requires_san_dns',
  REQUIRES_KEY_USAGE: 'requires_key_usage',
  FORBIDDEN_OIDS: 'forbidden_oids',
  MIN_SCT_COUNT: 'min_sct_count',
  NO_OBSOLETE_SIGNATURE: 'no_obsolete_signature',
  MIN_REMAINING_DAYS: 'min_remaining_days',
  REQUIRES_BASIC_CONSTRAINTS: 'requires_basic_constraints',
};

const SEVERITY_SCORE_MAP = {
  [RULE_SEVERITY.CRITICAL]: 30,
  [RULE_SEVERITY.HIGH]: 20,
  [RULE_SEVERITY.MEDIUM]: 10,
  [RULE_SEVERITY.LOW]: 5,
};

let policies = new Map();

function createDefaultPolicies() {
  const strictPolicy = createPolicy({
    name: 'strict',
    display_name: '严格合规策略',
    description: '适用于高安全等级场景，遵循业界最佳实践',
    rules: [
      {
        type: RULE_TYPE.MIN_KEY_LENGTH,
        severity: RULE_SEVERITY.CRITICAL,
        config: { min_length: 2048, rsa_min: 3072, ec_min: 256 },
        enabled: true,
      },
      {
        type: RULE_TYPE.SIGNATURE_ALGORITHM_WHITELIST,
        severity: RULE_SEVERITY.CRITICAL,
        config: {
          allowed_algorithms: [
            'sha256WithRSAEncryption',
            'sha384WithRSAEncryption',
            'sha512WithRSAEncryption',
            'ecdsa_with_sha256',
            'ecdsa_with_sha384',
            'ecdsa_with_sha512',
            'ed25519',
            'ed448',
          ],
        },
        enabled: true,
      },
      {
        type: RULE_TYPE.NO_OBSOLETE_SIGNATURE,
        severity: RULE_SEVERITY.CRITICAL,
        config: {},
        enabled: true,
      },
      {
        type: RULE_TYPE.MAX_VALIDITY_DAYS,
        severity: RULE_SEVERITY.HIGH,
        config: { max_days: 825 },
        enabled: true,
      },
      {
        type: RULE_TYPE.MIN_REMAINING_DAYS,
        severity: RULE_SEVERITY.MEDIUM,
        config: { min_days: 30, warn_days: 90 },
        enabled: true,
      },
      {
        type: RULE_TYPE.REQUIRES_SAN_DNS,
        severity: RULE_SEVERITY.HIGH,
        config: { require_at_least_one: true },
        enabled: true,
      },
      {
        type: RULE_TYPE.REQUIRES_KEY_USAGE,
        severity: RULE_SEVERITY.HIGH,
        config: {
          required_bits: ['digital_signature', 'key_encipherment'],
          forbid_ca_bits: true,
        },
        enabled: true,
      },
      {
        type: RULE_TYPE.MIN_SCT_COUNT,
        severity: RULE_SEVERITY.MEDIUM,
        config: { min_count: 2 },
        enabled: true,
      },
      {
        type: RULE_TYPE.FORBIDDEN_OIDS,
        severity: RULE_SEVERITY.MEDIUM,
        config: {
          forbidden_oids: ['1.2.840.113549.1.1.4', '1.2.840.113549.1.1.5'],
        },
        enabled: true,
      },
    ],
  });

  const relaxedPolicy = createPolicy({
    name: 'relaxed',
    display_name: '宽松合规策略',
    description: '适用于内部测试和低风险场景，兼容性优先',
    rules: [
      {
        type: RULE_TYPE.MIN_KEY_LENGTH,
        severity: RULE_SEVERITY.MEDIUM,
        config: { min_length: 1024, rsa_min: 1024, ec_min: 160 },
        enabled: true,
      },
      {
        type: RULE_TYPE.SIGNATURE_ALGORITHM_WHITELIST,
        severity: RULE_SEVERITY.MEDIUM,
        config: {
          allowed_algorithms: [
            'sha1WithRSAEncryption',
            'sha256WithRSAEncryption',
            'sha384WithRSAEncryption',
            'sha512WithRSAEncryption',
            'ecdsa_with_sha1',
            'ecdsa_with_sha256',
            'ecdsa_with_sha384',
            'ecdsa_with_sha512',
            'md5WithRSAEncryption',
            'ed25519',
            'ed448',
          ],
        },
        enabled: true,
      },
      {
        type: RULE_TYPE.NO_OBSOLETE_SIGNATURE,
        severity: RULE_SEVERITY.LOW,
        config: {},
        enabled: true,
      },
      {
        type: RULE_TYPE.MAX_VALIDITY_DAYS,
        severity: RULE_SEVERITY.LOW,
        config: { max_days: 3650 },
        enabled: true,
      },
      {
        type: RULE_TYPE.MIN_REMAINING_DAYS,
        severity: RULE_SEVERITY.LOW,
        config: { min_days: 7, warn_days: 30 },
        enabled: true,
      },
      {
        type: RULE_TYPE.REQUIRES_SAN_DNS,
        severity: RULE_SEVERITY.LOW,
        config: { require_at_least_one: false },
        enabled: true,
      },
      {
        type: RULE_TYPE.REQUIRES_KEY_USAGE,
        severity: RULE_SEVERITY.LOW,
        config: {
          required_bits: [],
          forbid_ca_bits: false,
        },
        enabled: true,
      },
      {
        type: RULE_TYPE.MIN_SCT_COUNT,
        severity: RULE_SEVERITY.LOW,
        config: { min_count: 0 },
        enabled: true,
      },
      {
        type: RULE_TYPE.FORBIDDEN_OIDS,
        severity: RULE_SEVERITY.LOW,
        config: { forbidden_oids: [] },
        enabled: true,
      },
    ],
  });

  policies.set('strict', strictPolicy);
  policies.set('relaxed', relaxedPolicy);
}

function createPolicy({ name, display_name, description, rules }) {
  return {
    name,
    display_name: display_name || name,
    description: description || '',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    rules: rules.map((rule, index) => ({
      ...rule,
      id: `${name}-rule-${index + 1}`,
    })),
  };
}

function addPolicy(policyData) {
  const { name } = policyData;
  if (!name) {
    throw new Error('策略名称不能为空');
  }
  if (policies.has(name)) {
    throw new Error(`策略 ${name} 已存在`);
  }
  const policy = createPolicy(policyData);
  policies.set(name, policy);
  return policy;
}

function getPolicy(name) {
  return policies.get(name) || null;
}

function getAllPolicies() {
  return Array.from(policies.values());
}

function deletePolicy(name) {
  if (!policies.has(name)) {
    throw new Error(`策略 ${name} 不存在`);
  }
  if (name === 'strict' || name === 'relaxed') {
    throw new Error('预置策略不能删除');
  }
  policies.delete(name);
  return true;
}

function updatePolicy(name, policyData) {
  if (!policies.has(name)) {
    throw new Error(`策略 ${name} 不存在`);
  }
  const existing = policies.get(name);
  const updated = {
    ...existing,
    ...policyData,
    name,
    updated_at: new Date().toISOString(),
    rules: policyData.rules
      ? policyData.rules.map((rule, index) => ({
          ...rule,
          id: `${name}-rule-${index + 1}`,
        }))
      : existing.rules,
  };
  policies.set(name, updated);
  return updated;
}

function evaluateRule(rule, parsedCert, cert, sctCount) {
  const result = {
    rule_id: rule.id,
    rule_type: rule.type,
    severity: rule.severity,
    status: RULE_STATUS.PASS,
    message: '',
    actual_value: null,
    expected_value: null,
  };

  if (!rule.enabled) {
    result.status = RULE_STATUS.PASS;
    result.message = '规则已禁用';
    return result;
  }

  switch (rule.type) {
    case RULE_TYPE.MIN_KEY_LENGTH:
      return evaluateMinKeyLength(rule, parsedCert, result);
    case RULE_TYPE.SIGNATURE_ALGORITHM_WHITELIST:
      return evaluateSignatureWhitelist(rule, parsedCert, result);
    case RULE_TYPE.NO_OBSOLETE_SIGNATURE:
      return evaluateNoObsoleteSignature(rule, parsedCert, result);
    case RULE_TYPE.MAX_VALIDITY_DAYS:
      return evaluateMaxValidityDays(rule, parsedCert, result);
    case RULE_TYPE.MIN_REMAINING_DAYS:
      return evaluateMinRemainingDays(rule, parsedCert, result);
    case RULE_TYPE.REQUIRES_SAN_DNS:
      return evaluateRequiresSanDns(rule, parsedCert, result);
    case RULE_TYPE.REQUIRES_KEY_USAGE:
      return evaluateRequiresKeyUsage(rule, parsedCert, result);
    case RULE_TYPE.MIN_SCT_COUNT:
      return evaluateMinSctCount(rule, sctCount, result);
    case RULE_TYPE.FORBIDDEN_OIDS:
      return evaluateForbiddenOids(rule, parsedCert, cert, result);
    case RULE_TYPE.REQUIRES_BASIC_CONSTRAINTS:
      return evaluateRequiresBasicConstraints(rule, parsedCert, result);
    default:
      result.status = RULE_STATUS.PASS;
      result.message = `未知规则类型: ${rule.type}`;
      return result;
  }
}

function evaluateMinKeyLength(rule, parsedCert, result) {
  const keyAlgo = parsedCert.public_key.algorithm;
  const keySize = parsedCert.public_key.key_size_bits;
  const curveName = parsedCert.public_key.curve_name;

  result.actual_value = `${keyAlgo} ${keySize} bits`;

  let minRequired = rule.config.min_length || 2048;
  if (keyAlgo.toUpperCase() === 'RSA') {
    minRequired = rule.config.rsa_min || rule.config.min_length || 2048;
  } else if (keyAlgo.toUpperCase() === 'EC') {
    minRequired = rule.config.ec_min || rule.config.min_length || 256;
  }

  result.expected_value = `>= ${minRequired} bits`;

  if (keySize >= minRequired) {
    result.status = RULE_STATUS.PASS;
    result.message = `密钥长度 ${keySize} bits 满足要求 (>= ${minRequired} bits)`;
  } else {
    result.status = RULE_STATUS.FAIL;
    result.message = `密钥长度不足: ${keySize} bits，要求 >= ${minRequired} bits`;
  }

  return result;
}

function evaluateSignatureWhitelist(rule, parsedCert, result) {
  const sigAlgo = parsedCert.signature_algorithm;
  result.actual_value = sigAlgo;
  result.expected_value = `允许: ${rule.config.allowed_algorithms.join(', ')}`;

  if (rule.config.allowed_algorithms.includes(sigAlgo)) {
    result.status = RULE_STATUS.PASS;
    result.message = `签名算法 ${sigAlgo} 在白名单中`;
  } else {
    result.status = RULE_STATUS.FAIL;
    result.message = `签名算法 ${sigAlgo} 不在允许的白名单中`;
  }

  return result;
}

function evaluateNoObsoleteSignature(rule, parsedCert, result) {
  const sigAlgo = parsedCert.signature_algorithm;
  result.actual_value = sigAlgo;
  result.expected_value = '非过时签名算法';

  if (OBSOLETE_SIGNATURE_ALGORITHMS.has(sigAlgo)) {
    result.status = RULE_STATUS.FAIL;
    result.message = `使用过时的签名算法: ${sigAlgo}`;
  } else {
    result.status = RULE_STATUS.PASS;
    result.message = `签名算法 ${sigAlgo} 不是过时算法`;
  }

  return result;
}

function evaluateMaxValidityDays(rule, parsedCert, result) {
  const validityDays = parsedCert.validity_days;
  const maxDays = rule.config.max_days || 825;

  result.actual_value = `${validityDays} 天`;
  result.expected_value = `<= ${maxDays} 天`;

  if (validityDays <= maxDays) {
    result.status = RULE_STATUS.PASS;
    result.message = `证书有效期 ${validityDays} 天，符合要求 (<= ${maxDays} 天)`;
  } else {
    result.status = RULE_STATUS.FAIL;
    result.message = `证书有效期过长: ${validityDays} 天，要求 <= ${maxDays} 天`;
  }

  return result;
}

function evaluateMinRemainingDays(rule, parsedCert, result) {
  const remainingDays = parsedCert.remaining_days;
  const minDays = rule.config.min_days || 30;
  const warnDays = rule.config.warn_days || 90;

  result.actual_value = `${remainingDays} 天`;
  result.expected_value = `>= ${minDays} 天 (警告阈值: ${warnDays} 天)`;

  if (remainingDays < 0) {
    result.status = RULE_STATUS.FAIL;
    result.message = `证书已过期 ${Math.abs(remainingDays)} 天`;
  } else if (remainingDays < minDays) {
    result.status = RULE_STATUS.FAIL;
    result.message = `证书剩余有效期不足: ${remainingDays} 天，要求 >= ${minDays} 天`;
  } else if (remainingDays < warnDays) {
    result.status = RULE_STATUS.WARN;
    result.message = `证书将在 ${remainingDays} 天后过期，建议提前续期 (警告阈值: ${warnDays} 天)`;
  } else {
    result.status = RULE_STATUS.PASS;
    result.message = `证书剩余有效期充足: ${remainingDays} 天`;
  }

  return result;
}

function evaluateRequiresSanDns(rule, parsedCert, result) {
  const requireAtLeastOne = rule.config.require_at_least_one !== false;
  const hasSan = parsedCert.subject_alt_name !== null && parsedCert.subject_alt_name !== undefined;
  const dnsNames = hasSan && parsedCert.subject_alt_name.dns_names ? parsedCert.subject_alt_name.dns_names : [];

  result.actual_value = hasSan ? `SAN DNS: [${dnsNames.join(', ')}]` : '无 SAN 扩展';
  result.expected_value = requireAtLeastOne ? 'SAN 至少包含 1 个 DNS 名称' : '不强制要求 SAN';

  if (!requireAtLeastOne) {
    result.status = RULE_STATUS.PASS;
    result.message = '不强制要求 SAN 扩展';
    return result;
  }

  if (dnsNames.length > 0) {
    result.status = RULE_STATUS.PASS;
    result.message = `SAN 包含 ${dnsNames.length} 个 DNS 名称: ${dnsNames.join(', ')}`;
  } else {
    result.status = RULE_STATUS.FAIL;
    result.message = 'SAN 扩展不包含任何 DNS 名称';
  }

  return result;
}

function evaluateRequiresKeyUsage(rule, parsedCert, result) {
  const requiredBits = rule.config.required_bits || [];
  const forbidCaBits = rule.config.forbid_ca_bits || false;
  const keyUsage = parsedCert.key_usage;

  if (!keyUsage) {
    result.actual_value = '无 keyUsage 扩展';
    result.expected_value = `需要 keyUsage 扩展，包含: ${requiredBits.join(', ')}`;
    result.status = RULE_STATUS.FAIL;
    result.message = '缺少 keyUsage 扩展';
    return result;
  }

  const keyUsageBits = [];
  if (keyUsage.digital_signature) keyUsageBits.push('digital_signature');
  if (keyUsage.content_commitment) keyUsageBits.push('content_commitment');
  if (keyUsage.key_encipherment) keyUsageBits.push('key_encipherment');
  if (keyUsage.data_encipherment) keyUsageBits.push('data_encipherment');
  if (keyUsage.key_agreement) keyUsageBits.push('key_agreement');
  if (keyUsage.key_cert_sign) keyUsageBits.push('key_cert_sign');
  if (keyUsage.crl_sign) keyUsageBits.push('crl_sign');

  result.actual_value = `keyUsage: [${keyUsageBits.join(', ')}]`;
  result.expected_value = `需要: ${requiredBits.join(', ')}${forbidCaBits ? '，禁止 key_cert_sign/crl_sign' : ''}`;

  for (const bit of requiredBits) {
    if (!keyUsage[bit]) {
      result.status = RULE_STATUS.FAIL;
      result.message = `keyUsage 缺少必需的位: ${bit}`;
      return result;
    }
  }

  if (forbidCaBits) {
    if (keyUsage.key_cert_sign || keyUsage.crl_sign) {
      result.status = RULE_STATUS.FAIL;
      result.message = '叶子证书不应包含 key_cert_sign 或 crl_sign 位';
      return result;
    }
  }

  result.status = RULE_STATUS.PASS;
  result.message = `keyUsage 符合要求，包含: ${keyUsageBits.join(', ')}`;
  return result;
}

function evaluateMinSctCount(rule, sctCount, result) {
  const minCount = rule.config.min_count || 2;

  result.actual_value = `${sctCount} 个 SCT`;
  result.expected_value = `>= ${minCount} 个 SCT`;

  if (sctCount >= minCount) {
    result.status = RULE_STATUS.PASS;
    result.message = `嵌入 ${sctCount} 个 SCT，满足要求 (>= ${minCount})`;
  } else if (minCount === 0) {
    result.status = RULE_STATUS.PASS;
    result.message = '不要求嵌入 SCT';
  } else {
    result.status = RULE_STATUS.FAIL;
    result.message = `嵌入 SCT 数量不足: ${sctCount} 个，要求 >= ${minCount} 个`;
  }

  return result;
}

function evaluateForbiddenOids(rule, parsedCert, cert, result) {
  const forbiddenOids = rule.config.forbidden_oids || [];
  const foundOids = [];

  if (forbiddenOids.length === 0) {
    result.status = RULE_STATUS.PASS;
    result.message = '没有配置禁止的 OID';
    result.actual_value = '无';
    result.expected_value = '无';
    return result;
  }

  if (forbiddenOids.includes(parsedCert.signature_algorithm_oid)) {
    foundOids.push(parsedCert.signature_algorithm_oid);
  }

  for (const ext of parsedCert.extensions) {
    if (forbiddenOids.includes(ext.oid)) {
      foundOids.push(ext.oid);
    }
  }

  result.actual_value = foundOids.length > 0 ? foundOids.join(', ') : '无';
  result.expected_value = `禁止的 OID: ${forbiddenOids.join(', ')}`;

  if (foundOids.length > 0) {
    result.status = RULE_STATUS.FAIL;
    result.message = `发现禁止的 OID: ${foundOids.join(', ')}`;
  } else {
    result.status = RULE_STATUS.PASS;
    result.message = '未发现禁止的 OID';
  }

  return result;
}

function evaluateRequiresBasicConstraints(rule, parsedCert, result) {
  const bc = parsedCert.basic_constraints;
  const expectCa = rule.config.expect_ca === true;

  result.actual_value = bc ? `is_ca=${bc.is_ca}, pathLen=${bc.path_length_constraint}` : '无 basicConstraints';
  result.expected_value = expectCa ? 'basicConstraints 标记为 CA' : 'basicConstraints 标记为非 CA';

  if (!bc) {
    result.status = RULE_STATUS.FAIL;
    result.message = '缺少 basicConstraints 扩展';
    return result;
  }

  if (expectCa) {
    if (bc.is_ca) {
      result.status = RULE_STATUS.PASS;
      result.message = 'basicConstraints 正确标记为 CA';
    } else {
      result.status = RULE_STATUS.FAIL;
      result.message = 'basicConstraints 未标记为 CA';
    }
  } else {
    if (!bc.is_ca) {
      result.status = RULE_STATUS.PASS;
      result.message = 'basicConstraints 正确标记为非 CA';
    } else {
      result.status = RULE_STATUS.FAIL;
      result.message = '叶子证书不应标记为 CA';
    }
  }

  return result;
}

function evaluateCertificate(certificatePem, policyName, format = 'pem') {
  const policy = getPolicy(policyName);
  if (!policy) {
    throw new Error(`策略 ${policyName} 不存在`);
  }

  const parsedCert = parseCertificate(certificatePem, format);
  const cert = loadCertificate(certificatePem, format);

  let sctCount = 0;
  try {
    const scts = getEmbeddedSCTs(certificatePem, format);
    sctCount = scts.length;
  } catch (e) {
    sctCount = 0;
  }

  const ruleResults = [];
  let totalScore = 100;
  let passCount = 0;
  let failCount = 0;
  let warnCount = 0;

  for (const rule of policy.rules) {
    const result = evaluateRule(rule, parsedCert, cert, sctCount);
    ruleResults.push(result);

    if (result.status === RULE_STATUS.FAIL) {
      failCount++;
      totalScore -= SEVERITY_SCORE_MAP[rule.severity] || 10;
    } else if (result.status === RULE_STATUS.WARN) {
      warnCount++;
      totalScore -= Math.floor((SEVERITY_SCORE_MAP[rule.severity] || 10) / 2);
    } else {
      passCount++;
    }
  }

  totalScore = Math.max(0, Math.min(100, totalScore));

  let complianceLevel;
  if (totalScore >= 90) {
    complianceLevel = '优秀';
  } else if (totalScore >= 75) {
    complianceLevel = '良好';
  } else if (totalScore >= 60) {
    complianceLevel = '合格';
  } else if (totalScore >= 40) {
    complianceLevel = '不合格';
  } else {
    complianceLevel = '严重不合格';
  }

  const keyStrength = assessKeyStrength(
    parsedCert.public_key.algorithm,
    parsedCert.public_key.key_size_bits,
    parsedCert.public_key.curve_name
  );

  return {
    policy_name: policy.name,
    policy_display_name: policy.display_name,
    certificate: {
      subject: parsedCert.subject.commonName || JSON.stringify(parsedCert.subject),
      issuer: parsedCert.issuer.commonName || JSON.stringify(parsedCert.issuer),
      serial_number: parsedCert.serial_number,
      not_before: parsedCert.not_before,
      not_after: parsedCert.not_after,
      validity_days: parsedCert.validity_days,
      remaining_days: parsedCert.remaining_days,
      signature_algorithm: parsedCert.signature_algorithm,
      key_algorithm: parsedCert.public_key.algorithm,
      key_size_bits: parsedCert.public_key.key_size_bits,
      key_strength: keyStrength,
      sct_count: sctCount,
      san_dns_names: parsedCert.subject_alt_name?.dns_names || [],
    },
    compliance_score: totalScore,
    compliance_level: complianceLevel,
    summary: {
      total_rules: policy.rules.length,
      passed: passCount,
      failed: failCount,
      warned: warnCount,
      enabled_rules: policy.rules.filter((r) => r.enabled).length,
    },
    rule_results: ruleResults,
  };
}

function evaluateBatchSites(sites, policyName) {
  const results = [];

  for (const site of sites) {
    try {
      const evalResult = evaluateCertificate(site.certificate_pem, policyName, site.format || 'pem');

      const signatureLevel = getSignatureAlgorithmLevel(evalResult.certificate.signature_algorithm);

      results.push({
        site_id: site.site_id,
        site_name: site.site_name || site.site_id,
        ...evalResult,
        signature_algorithm_level: signatureLevel,
      });
    } catch (e) {
      results.push({
        site_id: site.site_id,
        site_name: site.site_name || site.site_id,
        policy_name: policyName,
        error: e.message,
        compliance_score: 0,
        compliance_level: '解析失败',
        rule_results: [],
      });
    }
  }

  results.sort((a, b) => {
    if (a.error && !b.error) return 1;
    if (!a.error && b.error) return -1;
    if (a.compliance_score !== b.compliance_score) {
      return a.compliance_score - b.compliance_score;
    }

    const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
    const aFailCount = a.rule_results?.filter((r) => r.status === 'fail').reduce((sum, r) => sum + (severityOrder[r.severity] || 0), 0) || 0;
    const bFailCount = b.rule_results?.filter((r) => r.status === 'fail').reduce((sum, r) => sum + (severityOrder[r.severity] || 0), 0) || 0;
    return bFailCount - aFailCount;
  });

  const summary = {
    total_sites: results.length,
    failed_sites: results.filter((r) => r.error).length,
    compliant_sites: results.filter((r) => !r.error && r.compliance_score >= 60).length,
    non_compliant_sites: results.filter((r) => !r.error && r.compliance_score < 60).length,
    average_score:
      results.filter((r) => !r.error).length > 0
        ? Math.round((results.filter((r) => !r.error).reduce((sum, r) => sum + r.compliance_score, 0) / results.filter((r) => !r.error).length) * 100) / 100
        : 0,
  };

  return {
    policy_name: policyName,
    summary,
    results,
  };
}

function getSignatureAlgorithmLevel(sigAlgo) {
  const strongAlgorithms = ['sha384WithRSAEncryption', 'sha512WithRSAEncryption', 'ecdsa_with_sha384', 'ecdsa_with_sha512', 'ed25519', 'ed448'];
  const mediumAlgorithms = ['sha256WithRSAEncryption', 'ecdsa_with_sha256'];
  const weakAlgorithms = ['sha1WithRSAEncryption', 'ecdsa_with_sha1', 'sha1WithDSA', 'md5WithRSAEncryption', 'md2WithRSAEncryption'];

  if (strongAlgorithms.includes(sigAlgo)) return 'strong';
  if (mediumAlgorithms.includes(sigAlgo)) return 'medium';
  if (weakAlgorithms.includes(sigAlgo)) return 'weak';
  return 'unknown';
}

function generateExpiryCalendar(certificates, daysAhead = 90, format = 'json') {
  const now = new Date();
  const calendar = [];

  const parsedCerts = [];
  for (const certData of certificates) {
    try {
      const parsed = parseCertificate(certData.certificate_pem, certData.format || 'pem');
      parsedCerts.push({
        ...certData,
        parsed,
      });
    } catch (e) {
      continue;
    }
  }

  for (let i = 0; i <= daysAhead; i++) {
    const date = new Date(now.getTime() + i * 24 * 60 * 60 * 1000);
    const dateStr = date.toISOString().split('T')[0];

    const expiringOnDate = parsedCerts.filter((c) => {
      const notAfter = new Date(c.parsed.not_after);
      return (
        notAfter.getFullYear() === date.getFullYear() &&
        notAfter.getMonth() === date.getMonth() &&
        notAfter.getDate() === date.getDate()
      );
    });

    const expiringSoon = parsedCerts.filter((c) => {
      const remaining = c.parsed.remaining_days;
      return remaining >= 0 && remaining <= i;
    });

    const expired = parsedCerts.filter((c) => c.parsed.remaining_days < 0);

    calendar.push({
      date: dateStr,
      days_from_now: i,
      expiring_today: expiringOnDate.map((c) => ({
        site_id: c.site_id,
        subject: c.parsed.subject.commonName || JSON.stringify(c.parsed.subject),
        remaining_days: c.parsed.remaining_days,
      })),
      cumulative_expiring_soon: expiringSoon.length,
      total_expired: expired.length,
    });
  }

  if (format === 'markdown') {
    return {
      json: calendar,
      markdown: generateMarkdownCalendar(calendar, parsedCerts, daysAhead),
    };
  }

  return {
    json: calendar,
  };
}

function generateMarkdownCalendar(calendar, parsedCerts, daysAhead) {
  let md = `# 证书过期日历 (未来 ${daysAhead} 天)\n\n`;

  md += `## 概览\n\n`;
  md += `- 总证书数: ${parsedCerts.length}\n`;
  md += `- 已过期: ${parsedCerts.filter((c) => c.parsed.remaining_days < 0).length}\n`;
  md += `- 30 天内过期: ${parsedCerts.filter((c) => c.parsed.remaining_days >= 0 && c.parsed.remaining_days <= 30).length}\n`;
  md += `- 60 天内过期: ${parsedCerts.filter((c) => c.parsed.remaining_days >= 0 && c.parsed.remaining_days <= 60).length}\n`;
  md += `- 90 天内过期: ${parsedCerts.filter((c) => c.parsed.remaining_days >= 0 && c.parsed.remaining_days <= 90).length}\n\n`;

  md += `## 过期明细\n\n`;
  md += `| 日期 | 距今天数 | 今日过期 | 累计即将过期 |\n`;
  md += `|------|----------|----------|--------------|\n`;

  for (const day of calendar) {
    if (day.expiring_today.length > 0 || day.days_from_now % 7 === 0 || day.days_from_now === daysAhead) {
      const expiringNames = day.expiring_today.map((c) => c.subject).join(', ') || '-';
      md += `| ${day.date} | ${day.days_from_now} | ${expiringNames} | ${day.cumulative_expiring_soon} |\n`;
    }
  }

  const expiredCerts = parsedCerts.filter((c) => c.parsed.remaining_days < 0);
  if (expiredCerts.length > 0) {
    md += `\n## 已过期证书\n\n`;
    md += `| 主题 | 过期天数 | 剩余天数 |\n`;
    md += `|------|----------|----------|\n`;
    for (const c of expiredCerts) {
      md += `| ${c.parsed.subject.commonName || '-'} | ${Math.abs(c.parsed.remaining_days)} 天 | ${c.parsed.remaining_days} |\n`;
    }
  }

  const soonExpiring = parsedCerts
    .filter((c) => c.parsed.remaining_days >= 0 && c.parsed.remaining_days <= 30)
    .sort((a, b) => a.parsed.remaining_days - b.parsed.remaining_days);

  if (soonExpiring.length > 0) {
    md += `\n## 30 天内即将过期证书\n\n`;
    md += `| 主题 | 剩余天数 | 过期日期 |\n`;
    md += `|------|----------|----------|\n`;
    for (const c of soonExpiring) {
      md += `| ${c.parsed.subject.commonName || '-'} | ${c.parsed.remaining_days} | ${c.parsed.not_after.split('T')[0]} |\n`;
    }
  }

  return md;
}

module.exports = {
  RULE_STATUS,
  RULE_SEVERITY,
  RULE_TYPE,
  createDefaultPolicies,
  createPolicy,
  addPolicy,
  getPolicy,
  getAllPolicies,
  deletePolicy,
  updatePolicy,
  evaluateCertificate,
  evaluateBatchSites,
  generateExpiryCalendar,
  evaluateRule,
};
