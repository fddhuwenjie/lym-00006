const forge = require('node-forge');
const { OID_NAME_MAP, SIG_ALGO_OID_MAP, EXT_OID_NAME_MAP } = require('./constants');

function nameToDict(name) {
  const result = {};
  name.attributes.forEach(attr => {
    const key = OID_NAME_MAP[attr.type] || attr.type;
    if (result[key]) {
      result[key] += ', ' + attr.value;
    } else {
      result[key] = attr.value;
    }
  });
  return result;
}

function nameToString(name) {
  return name.attributes
    .map(attr => {
      const key = OID_NAME_MAP[attr.type] || attr.type;
      return `${key}=${attr.value}`;
    })
    .join(', ');
}

function getSigAlgoName(oid) {
  return SIG_ALGO_OID_MAP[oid] || oid;
}

function getExtName(oid) {
  return EXT_OID_NAME_MAP[oid] || oid;
}

function serialToHex(serial) {
  let hex = serial.toString(16).toUpperCase();
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }
  return hex;
}

function formatSerial(serial) {
  return serial.toString();
}

function bigIntToString(bi) {
  if (typeof bi === 'number') {
    return bi.toString();
  }
  if (bi instanceof forge.jsbn.BigInteger) {
    return bi.toString();
  }
  if (bi && bi.toByteArray) {
    const bytes = bi.toByteArray();
    let result = BigInt(0);
    for (let i = 0; i < bytes.length; i++) {
      result = (result << 8n) + BigInt(bytes[i] & 0xff);
    }
    return result.toString();
  }
  return String(bi);
}

function bufferToHex(buffer) {
  return Buffer.from(buffer).toString('hex').toUpperCase();
}

function hexToBuffer(hex) {
  return Buffer.from(hex, 'hex');
}

function base64ToBuffer(base64) {
  return Buffer.from(base64, 'base64');
}

function pemToDer(pem) {
  const lines = pem.replace(/\r/g, '').split('\n');
  const base64 = lines.filter(line => !line.startsWith('-----')).join('');
  return base64ToBuffer(base64);
}

function derToPem(der, type = 'CERTIFICATE') {
  const base64 = Buffer.from(der).toString('base64');
  const lines = [];
  lines.push(`-----BEGIN ${type}-----`);
  for (let i = 0; i < base64.length; i += 64) {
    lines.push(base64.slice(i, i + 64));
  }
  lines.push(`-----END ${type}-----`);
  return lines.join('\n');
}

function loadCertificate(data, format = 'pem') {
  try {
    let cert;
    if (format === 'pem') {
      cert = forge.pki.certificateFromPem(data);
    } else {
      let derBuffer;
      if (typeof data === 'string') {
        try {
          derBuffer = base64ToBuffer(data);
        } catch (e) {
          derBuffer = hexToBuffer(data);
        }
      } else {
        derBuffer = Buffer.from(data);
      }
      const der64 = Buffer.from(derBuffer).toString('base64');
      const pem = derToPem(derBuffer, 'CERTIFICATE');
      cert = forge.pki.certificateFromPem(pem);
    }
    return cert;
  } catch (e) {
    throw new Error(`Failed to load certificate: ${e.message}`);
  }
}

function certToPem(cert) {
  return forge.pki.certificateToPem(cert);
}

function privateKeyToPem(key) {
  return forge.pki.privateKeyToPem(key);
}

function getCertSubjectKeyIdentifier(cert) {
  try {
    const ext = cert.getExtension('subjectKeyIdentifier');
    if (ext) {
      return bufferToHex(ext.subjectKeyIdentifier);
    }
  } catch (e) {}
  return null;
}

function getCertAuthorityKeyIdentifier(cert) {
  try {
    const ext = cert.getExtension('authorityKeyIdentifier');
    if (ext && ext.keyIdentifier) {
      return bufferToHex(ext.keyIdentifier);
    }
  } catch (e) {}
  return null;
}

function parseExtKeyUsageOid(oid) {
  const { EXT_KEY_USAGE_OID_MAP } = require('./constants');
  return EXT_KEY_USAGE_OID_MAP[oid] || oid;
}

function getDaysBetween(date1, date2) {
  const oneDay = 24 * 60 * 60 * 1000;
  return Math.floor((date2 - date1) / oneDay);
}

function encodeNameConstraints(permittedDnsNames = [], excludedDnsNames = []) {
  const asn1 = forge.asn1;

  function buildGeneralSubtrees(dnsNames) {
    const subtrees = [];
    dnsNames.forEach(dnsName => {
      const generalName = asn1.create(
        asn1.Class.CONTEXT_SPECIFIC,
        2,
        false,
        dnsName
      );
      const generalSubtree = asn1.create(
        asn1.Class.UNIVERSAL,
        asn1.Type.SEQUENCE,
        true,
        [generalName]
      );
      subtrees.push(generalSubtree);
    });
    return asn1.create(
      asn1.Class.UNIVERSAL,
      asn1.Type.SEQUENCE,
      true,
      subtrees
    );
  }

  const nameConstraintsSeq = asn1.create(
    asn1.Class.UNIVERSAL,
    asn1.Type.SEQUENCE,
    true,
    []
  );

  if (permittedDnsNames.length > 0) {
    const permitted = asn1.create(
      asn1.Class.CONTEXT_SPECIFIC,
      0,
      true,
      [buildGeneralSubtrees(permittedDnsNames)]
    );
    nameConstraintsSeq.value.push(permitted);
  }

  if (excludedDnsNames.length > 0) {
    const excluded = asn1.create(
      asn1.Class.CONTEXT_SPECIFIC,
      1,
      true,
      [buildGeneralSubtrees(excludedDnsNames)]
    );
    nameConstraintsSeq.value.push(excluded);
  }

  return nameConstraintsSeq;
}

module.exports = {
  nameToDict,
  nameToString,
  getSigAlgoName,
  getExtName,
  serialToHex,
  formatSerial,
  bigIntToString,
  bufferToHex,
  hexToBuffer,
  base64ToBuffer,
  pemToDer,
  derToPem,
  loadCertificate,
  certToPem,
  privateKeyToPem,
  getCertSubjectKeyIdentifier,
  getCertAuthorityKeyIdentifier,
  parseExtKeyUsageOid,
  getDaysBetween,
  encodeNameConstraints,
};
