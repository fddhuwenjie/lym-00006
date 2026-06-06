const forge = require('node-forge');
const { ctLog } = require('./ct_log');
const { bufferToHex, pemToDer } = require('./utils');

const SCT_EXTENSION_OID = '1.3.6.1.4.1.11129.2.4.2';

function parseSCTListFromCert(cert) {
  const sctExt = cert.getExtension(SCT_EXTENSION_OID);
  if (!sctExt) {
    return [];
  }

  let extValue;
  if (sctExt.value && typeof sctExt.value === 'string') {
    extValue = Buffer.from(sctExt.value, 'binary');
  } else if (sctExt.value) {
    extValue = Buffer.from(sctExt.value);
  } else {
    return [];
  }

  return parseSCTList(extValue);
}

function parseSCTList(data) {
  const scts = [];
  let offset = 0;

  if (data.length < 2) {
    return scts;
  }

  const listLength = data.readUInt16BE(offset);
  offset += 2;

  const endOffset = Math.min(offset + listLength, data.length);

  while (offset < endOffset) {
    if (offset + 2 > data.length) break;
    const sctLength = data.readUInt16BE(offset);
    offset += 2;

    if (offset + sctLength > data.length) break;
    const sctData = data.slice(offset, offset + sctLength);
    offset += sctLength;

    const sct = parseSingleSCT(sctData);
    if (sct) {
      scts.push(sct);
    }
  }

  return scts;
}

function parseSingleSCT(data) {
  try {
    let offset = 0;

    const version = data[offset];
    offset += 1;

    if (offset + 32 > data.length) return null;
    const logId = data.slice(offset, offset + 32);
    offset += 32;

    if (offset + 8 > data.length) return null;
    const timestamp = Number(data.readBigUInt64BE(offset));
    offset += 8;

    if (offset + 2 > data.length) return null;
    const extensionsLength = data.readUInt16BE(offset);
    offset += 2;

    let extensions = '';
    if (extensionsLength > 0) {
      if (offset + extensionsLength > data.length) return null;
      extensions = data.slice(offset, offset + extensionsLength).toString('hex');
      offset += extensionsLength;
    }

    if (offset + 2 > data.length) return null;
    const hashAlgorithm = data[offset];
    const signatureAlgorithm = data[offset + 1];
    offset += 2;

    if (offset + 2 > data.length) return null;
    const signatureLength = data.readUInt16BE(offset);
    offset += 2;

    let signature = '';
    if (signatureLength > 0) {
      if (offset + signatureLength > data.length) return null;
      signature = data.slice(offset, offset + signatureLength).toString('hex');
      offset += signatureLength;
    }

    const digitallySigned = Buffer.alloc(4 + signatureLength);
    digitallySigned[0] = hashAlgorithm;
    digitallySigned[1] = signatureAlgorithm;
    digitallySigned.writeUInt16BE(signatureLength, 2);
    if (signatureLength > 0) {
      Buffer.from(signature, 'hex').copy(digitallySigned, 4);
    }

    return {
      version,
      log_id: logId.toString('hex'),
      timestamp,
      timestamp_iso: new Date(timestamp).toISOString(),
      extensions,
      hash_algorithm: getHashAlgorithmName(hashAlgorithm),
      signature_algorithm: getSignatureAlgorithmName(signatureAlgorithm),
      signature: digitallySigned.toString('hex'),
    };
  } catch (e) {
    return null;
  }
}

function getHashAlgorithmName(id) {
  const map = {
    0: 'none',
    1: 'md5',
    2: 'sha1',
    3: 'sha224',
    4: 'sha256',
    5: 'sha384',
    6: 'sha512',
  };
  return map[id] || `unknown(${id})`;
}

function getSignatureAlgorithmName(id) {
  const map = {
    0: 'anonymous',
    1: 'rsa',
    2: 'dsa',
    3: 'ecdsa',
  };
  return map[id] || `unknown(${id})`;
}

function getEmbeddedSCTs(certificateData, format = 'pem') {
  let cert;
  try {
    if (format === 'pem') {
      cert = forge.pki.certificateFromPem(certificateData);
    } else if (format === 'der') {
      let derBuffer;
      if (typeof certificateData === 'string') {
        derBuffer = Buffer.from(certificateData, 'base64');
      } else {
        derBuffer = Buffer.from(certificateData);
      }
      const pem = require('./utils').derToPem(derBuffer, 'CERTIFICATE');
      cert = forge.pki.certificateFromPem(pem);
    } else {
      throw new Error(`Unsupported format: ${format}`);
    }
  } catch (e) {
    throw new Error(`Failed to load certificate: ${e.message}`);
  }

  const scts = parseSCTListFromCert(cert);
  return scts;
}

function verifyEmbeddedSCTs(certificateData, format = 'pem') {
  const scts = getEmbeddedSCTs(certificateData, format);
  const results = [];

  for (const sct of scts) {
    let localLogVerification = null;
    let can_verify_locally = false;

    if (sct.log_id === ctLog.logId.toString('hex')) {
      can_verify_locally = true;
      try {
        localLogVerification = ctLog.verifySCT(sct, certificateData, format);
      } catch (e) {
        localLogVerification = {
          valid: false,
          reason: `Verification error: ${e.message}`,
        };
      }
    }

    results.push({
      ...sct,
      can_verify_locally,
      locally_verified: can_verify_locally ? localLogVerification && localLogVerification.valid : null,
      verification_details: can_verify_locally ? localLogVerification : null,
    });
  }

  return {
    count: results.length,
    scts: results,
  };
}

module.exports = {
  SCT_EXTENSION_OID,
  parseSCTList,
  parseSingleSCT,
  parseSCTListFromCert,
  getEmbeddedSCTs,
  verifyEmbeddedSCTs,
};
