const forge = require('node-forge');
const {
  nameToDict,
  nameToString,
  getSigAlgoName,
  getExtName,
  serialToHex,
  formatSerial,
  bigIntToString,
  bufferToHex,
  loadCertificate,
  getCertSubjectKeyIdentifier,
  getCertAuthorityKeyIdentifier,
  parseExtKeyUsageOid,
  getDaysBetween,
} = require('./utils');
const { EXT_KEY_USAGE_OID_MAP } = require('./constants');

function parsePublicKey(cert) {
  const publicKey = cert.publicKey;
  const publicBytes = forge.pki.publicKeyToPem(publicKey);

  const keyInfo = {
    algorithm: '',
    key_size_bits: 0,
    curve_name: null,
    exponent: null,
    modulus: null,
    public_bytes: publicBytes,
  };

  if (publicKey.n && publicKey.e) {
    keyInfo.algorithm = 'RSA';
    keyInfo.key_size_bits = publicKey.n.bitLength();
    keyInfo.exponent = '0x' + publicKey.e.toString(16);
    keyInfo.modulus = publicKey.n.toString(16).toUpperCase();
  } else if (publicKey.type === 'EC') {
    keyInfo.algorithm = 'EC';
    keyInfo.key_size_bits = publicKey.bitLength || 256;
    if (publicKey.curve) {
      keyInfo.curve_name = publicKey.curve.name || publicKey.curve;
    } else {
      keyInfo.curve_name = 'secp256r1';
    }
  } else if (publicKey.type && publicKey.type.includes('DSA')) {
    keyInfo.algorithm = 'DSA';
    keyInfo.key_size_bits = publicKey.p.bitLength();
  } else if (publicKey.type && publicKey.type.includes('Ed25519')) {
    keyInfo.algorithm = 'Ed25519';
    keyInfo.key_size_bits = 256;
  } else if (publicKey.type && publicKey.type.includes('Ed448')) {
    keyInfo.algorithm = 'Ed448';
    keyInfo.key_size_bits = 448;
  } else {
    keyInfo.algorithm = 'Unknown';
    keyInfo.key_size_bits = 0;
  }

  return keyInfo;
}

function parseBasicConstraints(ext) {
  return {
    is_ca: ext.cA || false,
    path_length_constraint: ext.pathLenConstraint !== undefined ? ext.pathLenConstraint : null,
  };
}

function parseKeyUsage(ext) {
  return {
    digital_signature: ext.digitalSignature || false,
    content_commitment: ext.nonRepudiation || false,
    key_encipherment: ext.keyEncipherment || false,
    data_encipherment: ext.dataEncipherment || false,
    key_agreement: ext.keyAgreement || false,
    key_cert_sign: ext.keyCertSign || false,
    crl_sign: ext.cRLSign || false,
    encipher_only: ext.encipherOnly || false,
    decipher_only: ext.decipherOnly || false,
  };
}

function parseExtKeyUsage(ext) {
  if (!ext.extKeyUsage || !Array.isArray(ext.extKeyUsage)) {
    return [];
  }
  return ext.extKeyUsage.map(oid => parseExtKeyUsageOid(oid));
}

function parseSubjectAltName(ext) {
  const result = {
    dns_names: [],
    ip_addresses: [],
    emails: [],
    uris: [],
  };

  if (ext.altNames && Array.isArray(ext.altNames)) {
    ext.altNames.forEach(gn => {
      switch (gn.type) {
        case 2:
          result.dns_names.push(gn.value);
          break;
        case 7:
          result.ip_addresses.push(gn.value);
          break;
        case 1:
          result.emails.push(gn.value);
          break;
        case 6:
          result.uris.push(gn.value);
          break;
      }
    });
  }

  return result;
}

function parseCrlDistributionPoints(ext) {
  const result = [];
  if (ext.altNames && Array.isArray(ext.altNames)) {
    const entry = { urls: [] };
    ext.altNames.forEach(name => {
      if (name.type === 6) {
        entry.urls.push(name.value);
      }
    });
    if (entry.urls.length > 0) {
      result.push(entry);
    }
  }
  return result;
}

function parseAuthorityInfoAccess(ext) {
  const ocsp_urls = [];
  if (ext.accessDescriptions) {
    ext.accessDescriptions.forEach(ad => {
      if (ad.accessMethod === '1.3.6.1.5.5.7.48.1' && ad.accessLocation) {
        if (ad.accessLocation.type === 6) {
          ocsp_urls.push(ad.accessLocation.value);
        }
      }
    });
  }
  return ocsp_urls;
}

function parseNameConstraints(ext) {
  const permitted = [];
  const excluded = [];

  if (ext.permittedSubtrees) {
    ext.permittedSubtrees.forEach(subtree => {
      const gn = subtree.base;
      if (gn.type === 2) {
        permitted.push(`DNS:${gn.value}`);
      } else if (gn.type === 7) {
        permitted.push(`IP:${gn.value}`);
      } else if (gn.type === 1) {
        permitted.push(`EMAIL:${gn.value}`);
      } else if (gn.type === 6) {
        permitted.push(`URI:${gn.value}`);
      } else if (gn.type === 4) {
        permitted.push(`DIR:${nameToString(gn.value)}`);
      }
    });
  }

  if (ext.excludedSubtrees) {
    ext.excludedSubtrees.forEach(subtree => {
      const gn = subtree.base;
      if (gn.type === 2) {
        excluded.push(`DNS:${gn.value}`);
      } else if (gn.type === 7) {
        excluded.push(`IP:${gn.value}`);
      } else if (gn.type === 1) {
        excluded.push(`EMAIL:${gn.value}`);
      } else if (gn.type === 6) {
        excluded.push(`URI:${gn.value}`);
      }
    });
  }

  if (permitted.length === 0 && excluded.length === 0 && typeof ext.value === 'string') {
    try {
      const derBytes = forge.util.createBuffer(ext.value);
      const asn1 = forge.asn1.fromDer(derBytes);

      function parseGeneralName(gnAsn1) {
        if (gnAsn1.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC) {
          switch (gnAsn1.type) {
            case 2: return { prefix: 'DNS:', value: gnAsn1.value };
            case 7: return { prefix: 'IP:', value: gnAsn1.value };
            case 1: return { prefix: 'EMAIL:', value: gnAsn1.value };
            case 6: return { prefix: 'URI:', value: gnAsn1.value };
            default: return null;
          }
        }
        return null;
      }

      function parseGeneralSubtrees(subtreesAsn1) {
        const result = [];
        if (!subtreesAsn1 || !subtreesAsn1.value) return result;
        subtreesAsn1.value.forEach(subtree => {
          if (subtree.value && subtree.value.length > 0) {
            const gn = parseGeneralName(subtree.value[0]);
            if (gn) result.push(gn);
          }
        });
        return result;
      }

      if (asn1.value && asn1.value.length > 0) {
        asn1.value.forEach(seq => {
          if (seq.tagClass === forge.asn1.Class.CONTEXT_SPECIFIC) {
            if (seq.value && seq.value.length > 0) {
              const subtrees = parseGeneralSubtrees(seq.value[0]);
              subtrees.forEach(gn => {
                if (seq.type === 0) {
                  permitted.push(gn.prefix + gn.value);
                } else if (seq.type === 1) {
                  excluded.push(gn.prefix + gn.value);
                }
              });
            }
          }
        });
      }
    } catch (e) {}
  }

  return [permitted, excluded];
}

function parseExtensionValue(ext, cert) {
  const oid_str = ext.id || ext.oid;

  if (oid_str === '2.5.29.19') {
    return parseBasicConstraints(ext);
  } else if (oid_str === '2.5.29.15') {
    return parseKeyUsage(ext);
  } else if (oid_str === '2.5.29.37') {
    return parseExtKeyUsage(ext);
  } else if (oid_str === '2.5.29.17') {
    return parseSubjectAltName(ext);
  } else if (oid_str === '2.5.29.31') {
    return parseCrlDistributionPoints(ext);
  } else if (oid_str === '1.3.6.1.5.5.7.1.1') {
    return { ocsp_responders: parseAuthorityInfoAccess(ext) };
  } else if (oid_str === '2.5.29.30') {
    const [permitted, excluded] = parseNameConstraints(ext);
    return { permitted, excluded };
  } else if (oid_str === '2.5.29.14') {
    return ext.subjectKeyIdentifier ? bufferToHex(ext.subjectKeyIdentifier) : null;
  } else if (oid_str === '2.5.29.35') {
    const result = {};
    if (ext.keyIdentifier) {
      result.key_identifier = bufferToHex(ext.keyIdentifier);
    }
    if (ext.authorityCertSerialNumber) {
      result.serial_number = bigIntToString(ext.authorityCertSerialNumber);
    }
    return result;
  } else {
    try {
      if (ext.value) {
        return Buffer.from(ext.value, 'binary').toString('base64');
      }
      return JSON.stringify(ext);
    } catch (e) {
      return String(ext);
    }
  }
}

function parseCertificate(data, format = 'pem') {
  const cert = loadCertificate(data, format);

  const now = new Date();
  const notBefore = cert.validity.notBefore;
  const notAfter = cert.validity.notAfter;

  const validity_days = getDaysBetween(notBefore, notAfter);
  const remaining_days = getDaysBetween(now, notAfter);

  const public_key = parsePublicKey(cert);

  const extensions = [];
  let basic_constraints = null;
  let key_usage = null;
  let ext_key_usage = [];
  let subject_alt_name = null;
  let crl_distribution_points = [];
  let ocsp_responders = [];
  let name_constraints_permitted = [];
  let name_constraints_excluded = [];

  cert.extensions.forEach(ext => {
    const oid_str = ext.id || ext.oid;
    const ext_name = getExtName(oid_str);
    const ext_value = parseExtensionValue(ext, cert);

    extensions.push({
      oid: oid_str,
      name: ext_name,
      critical: ext.critical || false,
      value: ext_value,
    });

    if (oid_str === '2.5.29.19') {
      basic_constraints = parseBasicConstraints(ext);
    } else if (oid_str === '2.5.29.15') {
      key_usage = parseKeyUsage(ext);
    } else if (oid_str === '2.5.29.37') {
      ext_key_usage = parseExtKeyUsage(ext);
    } else if (oid_str === '2.5.29.17') {
      subject_alt_name = parseSubjectAltName(ext);
    } else if (oid_str === '2.5.29.31') {
      crl_distribution_points = parseCrlDistributionPoints(ext);
    } else if (oid_str === '1.3.6.1.5.5.7.1.1') {
      ocsp_responders = parseAuthorityInfoAccess(ext);
    } else if (oid_str === '2.5.29.30') {
      [name_constraints_permitted, name_constraints_excluded] = parseNameConstraints(ext);
    }
  });

  const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
  const fingerprint_sha1 = forge.md.sha1.create().update(der).digest().toHex().toUpperCase();
  const fingerprint_sha256 = forge.md.sha256.create().update(der).digest().toHex().toUpperCase();
  const signature = bufferToHex(cert.signature);

  const sig_algo_oid = cert.siginfo.algorithmOid || cert.signatureOid;

  const serial_str = bigIntToString(cert.serialNumber);

  return {
    version: cert.version,
    serial_number: serial_str,
    serial_number_hex: serialToHex(cert.serialNumber),
    signature_algorithm: getSigAlgoName(sig_algo_oid),
    signature_algorithm_oid: sig_algo_oid,
    issuer: nameToDict(cert.issuer),
    subject: nameToDict(cert.subject),
    not_before: notBefore.toISOString(),
    not_after: notAfter.toISOString(),
    validity_days: validity_days,
    remaining_days: remaining_days,
    public_key: public_key,
    extensions: extensions,
    basic_constraints: basic_constraints,
    key_usage: key_usage,
    ext_key_usage: ext_key_usage,
    subject_alt_name: subject_alt_name,
    crl_distribution_points: crl_distribution_points,
    ocsp_responders: ocsp_responders,
    name_constraints_permitted: name_constraints_permitted,
    name_constraints_excluded: name_constraints_excluded,
    fingerprint_sha1: fingerprint_sha1,
    fingerprint_sha256: fingerprint_sha256,
    signature: signature,
  };
}

module.exports = {
  parseCertificate,
  loadCertificate,
  parsePublicKey,
  parseBasicConstraints,
  parseKeyUsage,
  parseExtKeyUsage,
  parseSubjectAltName,
  parseCrlDistributionPoints,
  parseAuthorityInfoAccess,
  parseNameConstraints,
  getCertSubjectKeyIdentifier,
  getCertAuthorityKeyIdentifier,
};
