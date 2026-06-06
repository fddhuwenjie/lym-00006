const forge = require('node-forge');
const {
  loadCertificate,
  parseCertificate,
  getCertSubjectKeyIdentifier,
  getCertAuthorityKeyIdentifier,
} = require('./cert_parser');
const { nameToString } = require('./utils');

function isIssuerOf(potentialIssuer, cert) {
  if (!potentialIssuer.issuer || !cert.issuer) {
    return false;
  }

  const issuerSubjectStr = nameToString(potentialIssuer.subject);
  const certIssuerStr = nameToString(cert.issuer);
  if (issuerSubjectStr !== certIssuerStr) {
    return false;
  }

  const aki = getCertAuthorityKeyIdentifier(cert);
  const ski = getCertSubjectKeyIdentifier(potentialIssuer);

  if (aki !== null && ski !== null) {
    return aki === ski;
  }

  return true;
}

function findIssuer(cert, pool, usedSerials) {
  for (const issuer of pool) {
    if (usedSerials.has(issuer.serialNumber.toString())) {
      continue;
    }
    if (isIssuerOf(issuer, cert)) {
      return issuer;
    }
  }
  return null;
}

function isSelfSigned(cert) {
  return nameToString(cert.subject) === nameToString(cert.issuer);
}

function buildCertificateChain(request) {
  const { leaf_certificate, intermediate_certificates = [], format = 'pem' } = request;

  let leafCert;
  try {
    leafCert = loadCertificate(leaf_certificate, format);
  } catch (e) {
    return {
      success: false,
      chain: [],
      missing_issuers: [`Failed to load leaf certificate: ${e.message}`],
      ordered_issuer_subject: [],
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
        chain: [],
        missing_issuers: [`Failed to load intermediate certificate at index ${i}: ${e.message}`],
        ordered_issuer_subject: [],
      };
    }
  }

  const chain = [leafCert];
  const usedSerials = new Set([leafCert.serialNumber.toString()]);
  const missingIssuers = [];
  const orderedIssuerSubject = [
    `Subject: ${nameToString(leafCert.subject)}, Issuer: ${nameToString(leafCert.issuer)}`,
  ];

  let currentCert = leafCert;
  const maxIterations = intermediates.length + 10;
  let iterations = 0;

  while (iterations < maxIterations) {
    iterations++;

    if (isSelfSigned(currentCert)) {
      break;
    }

    const issuer = findIssuer(currentCert, intermediates, usedSerials);

    if (issuer === null) {
      missingIssuers.push(nameToString(currentCert.issuer));
      break;
    }

    chain.push(issuer);
    usedSerials.add(issuer.serialNumber.toString());
    orderedIssuerSubject.push(
      `Subject: ${nameToString(issuer.subject)}, Issuer: ${nameToString(issuer.issuer)}`
    );
    currentCert = issuer;
  }

  const parsedChain = [];
  for (const cert of chain) {
    const pem = forge.pki.certificateToPem(cert);
    const parsed = parseCertificate(pem, 'pem');
    parsedChain.push(parsed);
  }

  const success = missingIssuers.length === 0 && isSelfSigned(chain[chain.length - 1]);

  return {
    success: success,
    chain: parsedChain,
    missing_issuers: missingIssuers,
    ordered_issuer_subject: orderedIssuerSubject,
  };
}

function buildChainFromCerts(leafCert, intermediates, trustRoots) {
  const allCerts = [...intermediates, ...trustRoots];
  const chain = [leafCert];
  const usedSerials = new Set([leafCert.serialNumber.toString()]);
  const missingIssuers = [];

  let currentCert = leafCert;
  const maxIterations = allCerts.length + 10;
  let iterations = 0;

  while (iterations < maxIterations) {
    iterations++;

    if (isSelfSigned(currentCert)) {
      break;
    }

    const issuer = findIssuer(currentCert, allCerts, usedSerials);

    if (issuer === null) {
      missingIssuers.push(nameToString(currentCert.issuer));
      break;
    }

    chain.push(issuer);
    usedSerials.add(issuer.serialNumber.toString());
    currentCert = issuer;
  }

  let success = missingIssuers.length === 0;

  const inTrustRoots = trustRoots.some(
    root => root.serialNumber.toString() === chain[chain.length - 1].serialNumber.toString()
  );

  if (!inTrustRoots && !isSelfSigned(chain[chain.length - 1])) {
    success = false;
    const issuerName = nameToString(chain[chain.length - 1].issuer);
    if (!missingIssuers.includes(issuerName)) {
      missingIssuers.push(issuerName);
    }
  }

  return [success, chain, missingIssuers];
}

module.exports = {
  buildCertificateChain,
  buildChainFromCerts,
  isIssuerOf,
  findIssuer,
  isSelfSigned,
};
