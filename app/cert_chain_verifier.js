const forge = require('node-forge');
const {
  loadCertificate,
  parseCrlDistributionPoints,
  parseAuthorityInfoAccess,
  parseNameConstraints,
} = require('./cert_parser');
const { buildChainFromCerts, isSelfSigned } = require('./cert_chain_builder');
const { nameToString, getDaysBetween } = require('./utils');
const { RECOGNIZED_CRITICAL_EXTENSIONS } = require('./constants');

function getHashAlgorithm(sigOid) {
  const hashMap = {
    '1.2.840.113549.1.1.4': forge.md.md5.create(),
    '1.2.840.113549.1.1.5': forge.md.sha1.create(),
    '1.2.840.113549.1.1.11': forge.md.sha256.create(),
    '1.2.840.113549.1.1.12': forge.md.sha384.create(),
    '1.2.840.113549.1.1.13': forge.md.sha512.create(),
    '1.2.840.113549.1.1.14': forge.md.sha224.create(),
    '1.2.840.10040.4.3': forge.md.sha1.create(),
    '2.16.840.1.101.3.4.3.1': forge.md.sha224.create(),
    '2.16.840.1.101.3.4.3.2': forge.md.sha256.create(),
    '1.2.840.10045.4.1': forge.md.sha1.create(),
    '1.2.840.10045.4.3.1': forge.md.sha224.create(),
    '1.2.840.10045.4.3.2': forge.md.sha256.create(),
    '1.2.840.10045.4.3.3': forge.md.sha384.create(),
    '1.2.840.10045.4.3.4': forge.md.sha512.create(),
    '1.3.14.3.2.29': forge.md.sha1.create(),
  };

  return hashMap[sigOid] || null;
}

function verifySignature(cert, issuerCert) {
  try {
    const publicKey = issuerCert.publicKey;
    const sigOid = cert.siginfo.algorithmOid || cert.signatureOid;
    const hash = getHashAlgorithm(sigOid);

    if (!hash) {
      return [false, `Unsupported signature hash algorithm: ${sigOid}`];
    }

    const tbsCert = cert.tbsCertificate || cert.tbs;
    if (!tbsCert) {
      return [false, 'Cannot get TBS certificate for signature verification'];
    }

    let tbsBytes;
    try {
      const certAsn1 = forge.pki.certificateToAsn1(cert);
      tbsBytes = forge.asn1.toDer(certAsn1.value[0]).getBytes();
    } catch (e) {
      return [false, `Failed to encode TBS certificate: ${e.message}`];
    }

    const signature = cert.signature;
    const signatureBytes = forge.util.hexToBytes(forge.util.bytesToHex(signature));

    if (publicKey.n && publicKey.e) {
      const md = hash;
      md.update(tbsBytes, 'raw');
      const digest = md.digest().getBytes();

      try {
        const verified = publicKey.verify(digest, signatureBytes, 'RSASSA-PKCS1-V1_5');
        if (verified) {
          return [true, null];
        }
      } catch (e) {}

      try {
        const pss = forge.pss.create({
          md: hash,
          mgf: forge.mgf.mgf1.create(forge.md.sha1.create()),
          saltLength: 20,
        });
        const verified = publicKey.verify(digest, signatureBytes, pss);
        if (verified) {
          return [true, null];
        }
      } catch (e) {}

      try {
        const digestInfo = forge.pki.rsa.decrypt(signatureBytes, publicKey, null, true);
        if (digestInfo && digestInfo.digest && digest) {
          const digestInfoHex = forge.util.bytesToHex(digestInfo.digest);
          const expectedHex = forge.util.bytesToHex(digest);
          if (digestInfoHex === expectedHex) {
            return [true, null];
          }
        }
      } catch (e) {}

      return [false, 'Invalid signature'];
    } else if (publicKey.type && publicKey.type.includes('EC')) {
      try {
        const md = hash;
        md.update(tbsBytes, 'raw');
        const digest = md.digest().getBytes();
        const verified = publicKey.verify(digest, signatureBytes);
        if (verified) {
          return [true, null];
        }
      } catch (e) {}
      return [false, 'Invalid signature'];
    } else {
      return [false, 'Unsupported public key type for signature verification'];
    }
  } catch (e) {
    return [false, `Signature verification error: ${e.message}`];
  }
}

function verifyValidity(cert, checkTime = null) {
  const check = checkTime || new Date();
  const notBefore = cert.validity.notBefore;
  const notAfter = cert.validity.notAfter;

  if (check < notBefore) {
    return [false, `Certificate not yet valid. Valid from ${notBefore.toISOString()}, check time ${check.toISOString()}`];
  }

  if (check > notAfter) {
    return [false, `Certificate expired. Valid until ${notAfter.toISOString()}, check time ${check.toISOString()}`];
  }

  return [true, null];
}

function verifyPathLength(certs, index) {
  if (index >= certs.length - 1) {
    return [true, null];
  }

  const issuer = certs[index + 1];

  try {
    const bcExt = issuer.getExtension('basicConstraints');
    if (!bcExt) {
      return [false, 'Issuer certificate missing basicConstraints extension'];
    }

    if (!bcExt.cA) {
      return [false, 'Issuer certificate is not a CA (basicConstraints.cA=FALSE)'];
    }

    if (bcExt.pathLenConstraint !== undefined && bcExt.pathLenConstraint !== null) {
      const remainingCerts = index;
      if (remainingCerts > bcExt.pathLenConstraint) {
        return [false, `Path length constraint violated. CA has pathLengthConstraint=${bcExt.pathLenConstraint}, but ${remainingCerts} subordinate certificates remain in the chain`];
      }
    }
  } catch (e) {
    return [false, `Error checking path length: ${e.message}`];
  }

  return [true, null];
}

function checkCAKeyUsage(cert) {
  if (isSelfSigned(cert)) {
    return [true, null];
  }

  try {
    const kuExt = cert.getExtension('keyUsage');
    if (!kuExt) {
      return [false, 'CA certificate missing keyUsage extension'];
    }

    if (!kuExt.keyCertSign) {
      return [false, 'CA certificate missing keyCertSign in keyUsage'];
    }
  } catch (e) {
    return [false, `Error checking CA key usage: ${e.message}`];
  }

  return [true, null];
}

function matchesDnsConstraint(dnsName, constraint) {
  const dnsLower = dnsName.toLowerCase();
  const constraintLower = constraint.toLowerCase();

  if (dnsLower === constraintLower) {
    return true;
  }

  if (constraintLower.startsWith('.')) {
    return dnsLower.endsWith(constraintLower) || dnsLower === constraintLower.slice(1);
  }

  return dnsLower.endsWith('.' + constraintLower) || dnsLower === constraintLower;
}

function matchesIpConstraint(ipAddr, constraintStr) {
  try {
    if (constraintStr.includes('/')) {
      const cidr = require('net').createCIDR(constraintStr);
      return cidr.contains(ipAddr);
    } else {
      return ipAddr === constraintStr;
    }
  } catch (e) {
    return false;
  }
}

function verifyNameConstraints(certs, index) {
  for (let caIdx = index + 1; caIdx < certs.length; caIdx++) {
    const caCert = certs[caIdx];

    let ncExt;
    try {
      ncExt = caCert.getExtension('nameConstraints');
    } catch (e) {
      continue;
    }

    if (!ncExt) continue;

    const [permitted, excluded] = parseNameConstraints(ncExt);
    const cert = certs[index];
    const errors = [];

    let sanExt;
    try {
      sanExt = cert.getExtension('subjectAltName');
    } catch (e) {}

    for (const constraint of excluded) {
      if (constraint.startsWith('DNS:')) {
        const constraintDomain = constraint.slice(4);
        if (sanExt) {
          for (const gn of sanExt.altNames) {
            if (gn.type === 2 && matchesDnsConstraint(gn.value, constraintDomain)) {
              errors.push(`DNS name ${gn.value} excluded by constraint ${constraint}`);
            }
          }
        }
      } else if (constraint.startsWith('IP:')) {
        const constraintIp = constraint.slice(3);
        if (sanExt) {
          for (const gn of sanExt.altNames) {
            if (gn.type === 7 && matchesIpConstraint(gn.value, constraintIp)) {
              errors.push(`IP address ${gn.value} excluded by constraint ${constraint}`);
            }
          }
        }
      }
    }

    for (const constraint of permitted) {
      if (constraint.startsWith('DNS:')) {
        const constraintDomain = constraint.slice(4);
        if (sanExt) {
          let matchedAny = false;
          const dnsNames = [];
          for (const gn of sanExt.altNames) {
            if (gn.type === 2) {
              dnsNames.push(gn.value);
              if (matchesDnsConstraint(gn.value, constraintDomain)) {
                matchedAny = true;
              }
            }
          }
          if (!matchedAny && dnsNames.length > 0) {
            errors.push(`DNS names ${JSON.stringify(dnsNames)} not within permitted constraint ${constraint}`);
          }
        }
      }
    }

    if (errors.length > 0) {
      return [false, errors.join('; ')];
    }
  }

  return [true, null];
}

function verifyCriticalExtensions(cert) {
  const unrecognized = [];

  for (const ext of cert.extensions) {
    if (ext.critical) {
      const oidStr = ext.id || ext.oid;
      if (!RECOGNIZED_CRITICAL_EXTENSIONS.has(oidStr)) {
        unrecognized.push(`${oidStr} (${ext.name || 'unknown'})`);
      }
    }
  }

  if (unrecognized.length > 0) {
    return [false, `Unrecognized critical extensions: ${unrecognized.join(', ')}`];
  }

  return [true, null];
}

function verifyCertsChain(certs, checkTime = null, trustRoots = null) {
  if (!certs || certs.length === 0) {
    return {
      success: false,
      steps: [],
      overall_error: 'Empty certificate chain',
    };
  }

  const check = checkTime || new Date();
  const steps = [];
  let allPassed = true;

  for (let i = 0; i < certs.length; i++) {
    const cert = certs[i];
    const selfSigned = isSelfSigned(cert);

    const step = {
      index: i,
      subject: nameToString(cert.subject),
      issuer: nameToString(cert.issuer),
      is_self_signed: selfSigned,
      all_checks_passed: false,
    };

    step.all_checks_passed = true;

    const [validityOk, validityErr] = verifyValidity(cert, check);
    step.validity_valid = validityOk;
    step.validity_error = validityErr;
    if (!validityOk) {
      step.all_checks_passed = false;
      allPassed = false;
    }

    if (!selfSigned && i < certs.length - 1) {
      const issuer = certs[i + 1];

      const [sigOk, sigErr] = verifySignature(cert, issuer);
      step.signature_valid = sigOk;
      step.signature_error = sigErr;
      if (!sigOk) {
        step.all_checks_passed = false;
        allPassed = false;
      }

      const [plOk, plErr] = verifyPathLength(certs, i);
      step.path_length_valid = plOk;
      step.path_length_error = plErr;
      if (!plOk) {
        step.all_checks_passed = false;
        allPassed = false;
      }

      const [caKuOk, caKuErr] = checkCAKeyUsage(issuer);
      if (!caKuOk && step.path_length_error === null) {
        step.path_length_error = caKuErr;
        step.path_length_valid = false;
        step.all_checks_passed = false;
        allPassed = false;
      }

      const [ncOk, ncErr] = verifyNameConstraints(certs, i);
      step.name_constraints_valid = ncOk;
      step.name_constraints_error = ncErr;
      if (!ncOk) {
        step.all_checks_passed = false;
        allPassed = false;
      }
    } else if (selfSigned) {
      step.signature_valid = true;
      step.signature_error = null;
      step.path_length_valid = true;
      step.path_length_error = null;
      step.name_constraints_valid = true;
      step.name_constraints_error = null;
    } else {
      step.signature_valid = false;
      step.signature_error = 'No issuer available for signature verification';
      step.path_length_valid = true;
      step.path_length_error = null;
      step.name_constraints_valid = true;
      step.name_constraints_error = null;
      step.all_checks_passed = false;
      allPassed = false;
    }

    const [ceOk, ceErr] = verifyCriticalExtensions(cert);
    step.critical_extensions_valid = ceOk;
    step.critical_extensions_error = ceErr;
    if (!ceOk) {
      step.all_checks_passed = false;
      allPassed = false;
    }

    steps.push(step);
  }

  if (trustRoots !== null && trustRoots.length > 0) {
    const rootCert = certs[certs.length - 1];
    const isTrusted = trustRoots.some(
      root => root.serialNumber.toString() === rootCert.serialNumber.toString()
    );
    if (!isTrusted) {
      allPassed = false;
    }
  }

  return {
    success: allPassed,
    steps: steps,
    overall_error: allPassed ? null : 'One or more verification steps failed',
  };
}

function verifyCertificateChain(request, checkTime = null, trustRoots = null) {
  const { leaf_certificate, intermediate_certificates = [], format = 'pem' } = request;

  let leafCert;
  try {
    leafCert = loadCertificate(leaf_certificate, format);
  } catch (e) {
    return {
      success: false,
      steps: [],
      overall_error: `Failed to load leaf certificate: ${e.message}`,
    };
  }

  const intermediates = [];
  for (let i = 0; i < intermediate_certificates.length; i++) {
    try {
      const cert = loadCertificate(intermediate_certificates[i], format);
      intermediates.push(cert);
    } catch (e) {
      return {
        success: false,
        steps: [],
        overall_error: `Failed to load intermediate certificate at index ${i}: ${e.message}`,
      };
    }
  }

  const [chainSuccess, chainCerts, missingIssuers] = buildChainFromCerts(
    leafCert,
    intermediates,
    trustRoots || []
  );

  if (!chainSuccess) {
    return {
      success: false,
      steps: [],
      overall_error: `Chain build failed. Missing issuers: ${missingIssuers.join('; ')}`,
    };
  }

  return verifyCertsChain(chainCerts, checkTime, trustRoots);
}

module.exports = {
  verifyCertificateChain,
  verifyCertsChain,
  verifySignature,
  verifyValidity,
  verifyPathLength,
  verifyNameConstraints,
  verifyCriticalExtensions,
};
