const forge = require('node-forge');
const { loadCertificate, parseCrlDistributionPoints, parseAuthorityInfoAccess } = require('./cert_parser');
const { nameToString } = require('./utils');
const { RevocationStatus } = require('./constants');

let mockCrlDb = {};
let mockOcspDb = {};
let mockCrlByIssuer = {};

function initMockRevocationData() {
  mockCrlDb = {};
  mockOcspDb = {};
  mockCrlByIssuer = {};

  const now = new Date();

  const rootCrl = {
    issuer: 'CN=Test Root CA, O=Test Org, C=CN',
    issuer_cn: 'Test Root CA',
    entries: {},
    last_update: new Date(now.getTime() - 24 * 60 * 60 * 1000),
    next_update: new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000),
    crl_number: 1001,
  };
  mockCrlDb['http://crl.test-root.example.com/root.crl'] = rootCrl;
  mockCrlByIssuer['CN=Test Root CA, O=Test Org, C=CN'] = rootCrl;

  const intermediateCrl = {
    issuer: 'CN=Test Intermediate CA, O=Test Org, C=CN',
    issuer_cn: 'Test Intermediate CA',
    entries: {},
    last_update: new Date(now.getTime() - 24 * 60 * 60 * 1000),
    next_update: new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000),
    crl_number: 2001,
  };
  mockCrlDb['http://crl.test-intermediate.example.com/intermediate.crl'] = intermediateCrl;
  mockCrlByIssuer['CN=Test Intermediate CA, O=Test Org, C=CN'] = intermediateCrl;

  const revokedSerial1 = '12345678901234567890123456789012345678';
  intermediateCrl.entries[revokedSerial1] = {
    serial_number: revokedSerial1,
    revocation_date: new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000),
    reason: 'key_compromise',
  };
  mockOcspDb[revokedSerial1] = {
    serial_number: revokedSerial1,
    status: RevocationStatus.REVOKED,
    revocation_date: new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000),
    revocation_reason: 'key_compromise',
    produced_at: now,
    this_update: now,
    next_update: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
    responder_id: 'CN=Test OCSP Responder, O=Test Org, C=CN',
  };

  const revokedSerial2 = '98765432109876543210987654321098765432';
  intermediateCrl.entries[revokedSerial2] = {
    serial_number: revokedSerial2,
    revocation_date: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000),
    reason: 'cessation_of_operation',
  };
  mockOcspDb[revokedSerial2] = {
    serial_number: revokedSerial2,
    status: RevocationStatus.REVOKED,
    revocation_date: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000),
    revocation_reason: 'cessation_of_operation',
    produced_at: now,
    this_update: now,
    next_update: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
    responder_id: 'CN=Test OCSP Responder, O=Test Org, C=CN',
  };

  const goodSerial = '11111111111111111111111111111111111111';
  mockOcspDb[goodSerial] = {
    serial_number: goodSerial,
    status: RevocationStatus.GOOD,
    revocation_date: null,
    revocation_reason: null,
    produced_at: now,
    this_update: now,
    next_update: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
    responder_id: 'CN=Test OCSP Responder, O=Test Org, C=CN',
  };
}

function checkCrl(cert, crlUrls = null) {
  const serial = cert.serialNumber.toString();
  const issuerStr = nameToString(cert.issuer);

  let crl = null;
  let crlUrlUsed = null;

  if (crlUrls && crlUrls.length > 0) {
    for (const url of crlUrls) {
      if (mockCrlDb[url]) {
        crl = mockCrlDb[url];
        crlUrlUsed = url;
        break;
      }
    }
  }

  if (crl === null && mockCrlByIssuer[issuerStr]) {
    crl = mockCrlByIssuer[issuerStr];
    crlUrlUsed = 'issuer_matched';
  }

  if (crl === null) {
    return [RevocationStatus.UNKNOWN, null];
  }

  const now = new Date();
  if (now > crl.next_update) {
    return [RevocationStatus.UNKNOWN, {
      error: 'CRL has expired',
      crl_issuer: crl.issuer,
      crl_next_update: crl.next_update.toISOString(),
      crl_url: crlUrlUsed,
    }];
  }

  if (crl.entries[serial]) {
    const entry = crl.entries[serial];
    const rawEntry = {
      serial_number: serial,
      revocation_date: entry.revocation_date.toISOString(),
      reason: entry.reason,
    };
    return [RevocationStatus.REVOKED, {
      crl_issuer: crl.issuer,
      crl_url: crlUrlUsed,
      crl_last_update: crl.last_update.toISOString(),
      crl_next_update: crl.next_update.toISOString(),
      crl_number: crl.crl_number,
      entry: rawEntry,
    }];
  }

  return [RevocationStatus.GOOD, {
    crl_issuer: crl.issuer,
    crl_url: crlUrlUsed,
    crl_last_update: crl.last_update.toISOString(),
    crl_next_update: crl.next_update.toISOString(),
    crl_number: crl.crl_number,
    total_revoked_entries: Object.keys(crl.entries).length,
  }];
}

function checkOcsp(cert, ocspUrls = null) {
  const serial = cert.serialNumber.toString();

  if (mockOcspDb[serial]) {
    const response = mockOcspDb[serial];
    const now = new Date();

    if (now > response.next_update) {
      return [RevocationStatus.UNKNOWN, {
        error: 'OCSP response has expired',
        responder_id: response.responder_id,
        next_update: response.next_update.toISOString(),
      }];
    }

    const rawResponse = {
      serial_number: response.serial_number,
      status: response.status,
      revocation_date: response.revocation_date ? response.revocation_date.toISOString() : null,
      revocation_reason: response.revocation_reason,
      produced_at: response.produced_at.toISOString(),
      this_update: response.this_update.toISOString(),
      next_update: response.next_update.toISOString(),
      responder_id: response.responder_id,
      ocsp_url: ocspUrls && ocspUrls.length > 0 ? ocspUrls[0] : 'mock',
    };

    return [response.status, rawResponse];
  }

  return [RevocationStatus.UNKNOWN, {
    error: 'No OCSP response found for this certificate',
    serial_number: serial,
  }];
}

function checkRevocation(cert, crlUrls = null, ocspUrls = null, preferOcsp = true) {
  if (preferOcsp && ocspUrls && ocspUrls.length > 0) {
    const [status, ocspRaw] = checkOcsp(cert, ocspUrls);
    if (status !== RevocationStatus.UNKNOWN) {
      let revokedAt = null;
      let reason = null;
      if (ocspRaw && status === RevocationStatus.REVOKED) {
        if (ocspRaw.revocation_date) {
          revokedAt = new Date(ocspRaw.revocation_date);
        }
        reason = ocspRaw.revocation_reason;
      }

      return {
        status: status,
        revoked_at: revokedAt ? revokedAt.toISOString() : null,
        reason: reason,
        check_method: 'OCSP',
        raw_crl_entry: null,
        raw_ocsp_response: ocspRaw,
      };
    }
  }

  const [status, crlRaw] = checkCrl(cert, crlUrls);

  if (status === RevocationStatus.UNKNOWN && ocspUrls && ocspUrls.length > 0) {
    const [ocspStatus, ocspRaw] = checkOcsp(cert, ocspUrls);
    if (ocspStatus !== RevocationStatus.UNKNOWN) {
      let revokedAt = null;
      let reason = null;
      if (ocspRaw && ocspStatus === RevocationStatus.REVOKED) {
        if (ocspRaw.revocation_date) {
          revokedAt = new Date(ocspRaw.revocation_date);
        }
        reason = ocspRaw.revocation_reason;
      }

      return {
        status: ocspStatus,
        revoked_at: revokedAt ? revokedAt.toISOString() : null,
        reason: reason,
        check_method: 'OCSP',
        raw_crl_entry: null,
        raw_ocsp_response: ocspRaw,
      };
    }
  }

  let revokedAt = null;
  let reason = null;
  if (crlRaw && status === RevocationStatus.REVOKED) {
    const entry = crlRaw.entry || {};
    if (entry.revocation_date) {
      revokedAt = new Date(entry.revocation_date);
    }
    reason = entry.reason;
  }

  return {
    status: status,
    revoked_at: revokedAt ? revokedAt.toISOString() : null,
    reason: reason,
    check_method: status !== RevocationStatus.UNKNOWN ? 'CRL' : null,
    raw_crl_entry: crlRaw,
    raw_ocsp_response: null,
  };
}

function addRevokedCertificate(issuerCn, serialNumber, revocationReason = 'key_compromise', revocationDate = null) {
  const now = new Date();
  const revDate = revocationDate || now;

  for (const [issuerStr, crl] of Object.entries(mockCrlByIssuer)) {
    if (issuerStr.includes(issuerCn)) {
      crl.entries[serialNumber.toString()] = {
        serial_number: serialNumber.toString(),
        revocation_date: revDate,
        reason: revocationReason,
      };

      mockOcspDb[serialNumber.toString()] = {
        serial_number: serialNumber.toString(),
        status: RevocationStatus.REVOKED,
        revocation_date: revDate,
        revocation_reason: revocationReason,
        produced_at: now,
        this_update: now,
        next_update: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
        responder_id: 'CN=Test OCSP Responder, O=Test Org, C=CN',
      };
      return true;
    }
  }

  return false;
}

initMockRevocationData();

module.exports = {
  checkRevocation,
  checkCrl,
  checkOcsp,
  addRevokedCertificate,
  initMockRevocationData,
};
