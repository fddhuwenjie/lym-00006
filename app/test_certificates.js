const forge = require('node-forge');
const {
  addRevokedCertificate,
  initMockRevocationData,
} = require('./revocation_checker');
const { certToPem, privateKeyToPem, encodeNameConstraints } = require('./utils');

let testCertificates = [];

function generateRSAKey(keySize = 2048) {
  return forge.pki.rsa.generateKeyPair(keySize);
}

function generateSerial() {
  return Math.floor(Math.random() * Math.pow(2, 32)).toString();
}

function buildSubjectAttrs(kwargs) {
  const attrs = [];
  for (const [key, value] of Object.entries(kwargs)) {
    attrs.push({ name: key, value: value });
  }
  return attrs;
}

function createRootCA(subjectKwargs, notBefore, notAfter, keySize = 4096, signatureAlgorithm = 'sha256') {
  const keys = generateRSAKey(keySize);
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = generateSerial();
  cert.validity.notBefore = notBefore;
  cert.validity.notAfter = notAfter;

  const subjectAttrs = buildSubjectAttrs(subjectKwargs);
  cert.setSubject(subjectAttrs);
  cert.setIssuer(subjectAttrs);

  cert.setExtensions([
    {
      name: 'basicConstraints',
      cA: true,
      pathLenConstraint: null,
      critical: true,
    },
    {
      name: 'keyUsage',
      keyCertSign: true,
      cRLSign: true,
      digitalSignature: true,
      critical: true,
    },
    {
      name: 'subjectKeyIdentifier',
    },
    {
      name: 'authorityKeyIdentifier',
      keyIdentifier: true,
      authorityCertSerialNumber: true,
    },
  ]);

  cert.sign(keys.privateKey, forge.md[signatureAlgorithm].create());
  return [cert, keys.privateKey];
}

function createIntermediateCA(subjectKwargs, issuerCert, issuerPrivateKey, notBefore, notAfter, pathLength = 0, keySize = 2048, signatureAlgorithm = 'sha256') {
  const keys = generateRSAKey(keySize);
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = generateSerial();
  cert.validity.notBefore = notBefore;
  cert.validity.notAfter = notAfter;

  cert.setSubject(buildSubjectAttrs(subjectKwargs));
  cert.setIssuer(issuerCert.subject.attributes);

  cert.setExtensions([
    {
      name: 'basicConstraints',
      cA: true,
      pathLenConstraint: pathLength,
      critical: true,
    },
    {
      name: 'keyUsage',
      keyCertSign: true,
      cRLSign: true,
      digitalSignature: true,
      critical: true,
    },
    {
      name: 'subjectKeyIdentifier',
    },
    {
      name: 'authorityKeyIdentifier',
      keyIdentifier: true,
      authorityCertSerialNumber: true,
    },
    {
      name: 'cRLDistributionPoints',
      altNames: [
        { type: 6, value: 'http://crl.test-intermediate.example.com/intermediate.crl' },
      ],
    },
  ]);

  cert.sign(issuerPrivateKey, forge.md[signatureAlgorithm].create());
  return [cert, keys.privateKey];
}

function createLeafCertificate(subjectKwargs, issuerCert, issuerPrivateKey, notBefore, notAfter, options = {}) {
  const keys = generateRSAKey(options.keySize || 2048);
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = options.serialNumber || generateSerial();
  cert.validity.notBefore = notBefore;
  cert.validity.notAfter = notAfter;

  cert.setSubject(buildSubjectAttrs(subjectKwargs));
  cert.setIssuer(issuerCert.subject.attributes);

  const extensions = [
    {
      name: 'basicConstraints',
      cA: false,
      critical: true,
    },
    {
      name: 'keyUsage',
      digitalSignature: true,
      keyEncipherment: true,
      critical: true,
    },
    {
      name: 'extKeyUsage',
      serverAuth: true,
      clientAuth: true,
    },
    {
      name: 'subjectKeyIdentifier',
    },
    {
      name: 'authorityKeyIdentifier',
      keyIdentifier: true,
      authorityCertSerialNumber: true,
    },
    {
      name: 'cRLDistributionPoints',
      altNames: [
        { type: 6, value: 'http://crl.test-intermediate.example.com/intermediate.crl' },
      ],
    },
  ];

  if (options.dnsNames && options.dnsNames.length > 0) {
    const altNames = options.dnsNames.map(dns => ({ type: 2, value: dns }));
    extensions.push({
      name: 'subjectAltName',
      altNames: altNames,
    });
  }

  if (options.nameConstraints) {
    const ncValue = encodeNameConstraints(
      options.nameConstraints.permittedDnsNames || [],
      options.nameConstraints.excludedDnsNames || []
    );
    extensions.push({
      id: '2.5.29.30',
      critical: true,
      value: ncValue,
    });
  }

  cert.setExtensions(extensions);
  cert.sign(issuerPrivateKey, forge.md[options.signatureAlgorithm || 'sha256'].create());

  return [cert, keys.privateKey];
}

function generateAllTestCertificates() {
  testCertificates = [];
  initMockRevocationData();

  const now = new Date();

  const rootSubject = {
    commonName: 'Test Root CA',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [rootCert, rootKey] = createRootCA(
    rootSubject,
    new Date(now.getTime() - 365 * 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 3650 * 24 * 60 * 60 * 1000),
    4096,
    'sha256'
  );

  const intermediateSubject = {
    commonName: 'Test Intermediate CA',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [intermediateCert, intermediateKey] = createIntermediateCA(
    intermediateSubject,
    rootCert,
    rootKey,
    new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 1825 * 24 * 60 * 60 * 1000),
    0,
    2048,
    'sha256'
  );

  const cert1Subject = {
    commonName: 'valid.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert1, key1] = createLeafCertificate(
    cert1Subject,
    intermediateCert,
    intermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['valid.example.com', 'www.valid.example.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha256',
    }
  );
  const chain1 = certToPem(cert1) + certToPem(intermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-001-normal-chain',
    name: '正常证书链',
    description: '完整有效的证书链，包含叶子证书、中间CA和根CA',
    scenario: 'normal_chain',
    certificate_pem: certToPem(cert1),
    private_key_pem: privateKeyToPem(key1),
    chain_pem: chain1,
    expected_verification_result: 'valid',
  });

  const cert2Subject = {
    commonName: 'expired.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert2, key2] = createLeafCertificate(
    cert2Subject,
    intermediateCert,
    intermediateKey,
    new Date(now.getTime() - 400 * 24 * 60 * 60 * 1000),
    new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['expired.example.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha256',
    }
  );
  const chain2 = certToPem(cert2) + certToPem(intermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-002-expired',
    name: '已过期证书',
    description: '证书已超过有效期30天',
    scenario: 'expired',
    certificate_pem: certToPem(cert2),
    private_key_pem: privateKeyToPem(key2),
    chain_pem: chain2,
    expected_verification_result: 'invalid_expired',
  });

  const cert3Subject = {
    commonName: 'sha1-signed.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert3, key3] = createLeafCertificate(
    cert3Subject,
    intermediateCert,
    intermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['sha1-signed.example.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha1',
    }
  );
  const chain3 = certToPem(cert3) + certToPem(intermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-003-obsolete-sig',
    name: '过时签名算法证书',
    description: '使用 SHA1 签名算法，已被认为不安全',
    scenario: 'obsolete_signature',
    certificate_pem: certToPem(cert3),
    private_key_pem: privateKeyToPem(key3),
    chain_pem: chain3,
    expected_verification_result: 'valid_but_obsolete',
  });

  const revokedSerial = '12345678901234567890123456789012345678';
  const cert4Subject = {
    commonName: 'revoked.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert4, key4] = createLeafCertificate(
    cert4Subject,
    intermediateCert,
    intermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['revoked.example.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha256',
      serialNumber: revokedSerial,
    }
  );
  addRevokedCertificate(
    'Test Intermediate CA',
    revokedSerial,
    'key_compromise',
    new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)
  );
  const chain4 = certToPem(cert4) + certToPem(intermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-004-revoked',
    name: '已吊销证书',
    description: '证书已被 CRL 和 OCSP 标记为吊销（密钥泄露）',
    scenario: 'revoked',
    certificate_pem: certToPem(cert4),
    private_key_pem: privateKeyToPem(key4),
    chain_pem: chain4,
    expected_verification_result: 'invalid_revoked',
  });

  const ncIntermediateSubject = {
    commonName: 'Test NC Intermediate CA',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [ncIntermediateCert, ncIntermediateKey] = createIntermediateCA(
    ncIntermediateSubject,
    rootCert,
    rootKey,
    new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 1825 * 24 * 60 * 60 * 1000),
    0,
    2048,
    'sha256'
  );

  const ncExtValue = encodeNameConstraints(['good-domain.com'], []);
  ncIntermediateCert.setExtensions([
    ...ncIntermediateCert.extensions,
    {
      id: '2.5.29.30',
      critical: true,
      value: ncExtValue,
    },
  ]);
  ncIntermediateCert.sign(rootKey, forge.md.sha256.create());

  const cert5Subject = {
    commonName: 'bad-domain.evil.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert5, key5] = createLeafCertificate(
    cert5Subject,
    ncIntermediateCert,
    ncIntermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['bad-domain.evil.com', 'www.bad-domain.evil.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha256',
      nameConstraints: {
        permittedDnsNames: ['good-domain.com'],
        excludedDnsNames: [],
      },
    }
  );
  const chain5 = certToPem(cert5) + certToPem(ncIntermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-005-name-constraint-violation',
    name: '名称约束违规证书',
    description: '中间 CA 限制只能颁发 good-domain.com 的证书，但叶子证书用于 evil.com',
    scenario: 'name_constraint_violation',
    certificate_pem: certToPem(cert5),
    private_key_pem: privateKeyToPem(key5),
    chain_pem: chain5,
    expected_verification_result: 'invalid_name_constraint',
  });

  const cert6Subject = {
    commonName: 'weak-rsa.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert6, key6] = createLeafCertificate(
    cert6Subject,
    intermediateCert,
    intermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['weak-rsa.example.com'],
      keySize: 1024,
      signatureAlgorithm: 'sha256',
    }
  );
  const chain6 = certToPem(cert6) + certToPem(intermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-006-weak-key-expiring-soon',
    name: '弱密钥即将过期证书',
    description: '使用 1024 位 RSA 密钥，且将在 30 天内过期',
    scenario: 'weak_key_expiring_soon',
    certificate_pem: certToPem(cert6),
    private_key_pem: privateKeyToPem(key6),
    chain_pem: chain6,
    expected_verification_result: 'valid_but_weak',
  });

  const plIntermediateSubject = {
    commonName: 'Test PL Intermediate CA',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [plIntermediateCert, plIntermediateKey] = createIntermediateCA(
    plIntermediateSubject,
    rootCert,
    rootKey,
    new Date(now.getTime() - 180 * 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 1825 * 24 * 60 * 60 * 1000),
    0,
    2048,
    'sha256'
  );
  const cert7Subject = {
    commonName: 'www.example.com',
    organizationName: 'Test Org',
    countryName: 'CN',
  };
  const [cert7, key7] = createLeafCertificate(
    cert7Subject,
    plIntermediateCert,
    plIntermediateKey,
    new Date(now.getTime() - 24 * 60 * 60 * 1000),
    new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    {
      dnsNames: ['www.example.com'],
      keySize: 2048,
      signatureAlgorithm: 'sha256',
    }
  );
  const chain7 = certToPem(cert7) + certToPem(plIntermediateCert) + certToPem(rootCert);
  testCertificates.push({
    id: 'test-007-long-validity',
    name: '长有效期证书',
    description: '有效期超过 365 天的证书',
    scenario: 'long_validity',
    certificate_pem: certToPem(cert7),
    private_key_pem: privateKeyToPem(key7),
    chain_pem: chain7,
    expected_verification_result: 'valid',
  });

  return testCertificates;
}

function getTestCertificates() {
  if (testCertificates.length === 0) {
    generateAllTestCertificates();
  }
  return testCertificates;
}

function getTestCertificateById(certId) {
  const certs = getTestCertificates();
  for (const cert of certs) {
    if (cert.id === certId) {
      return cert;
    }
  }
  return null;
}

module.exports = {
  generateAllTestCertificates,
  getTestCertificates,
  getTestCertificateById,
};
