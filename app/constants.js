const OID_NAME_MAP = {
  '2.5.4.3': 'commonName',
  '2.5.4.6': 'countryName',
  '2.5.4.7': 'localityName',
  '2.5.4.8': 'stateOrProvinceName',
  '2.5.4.10': 'organizationName',
  '2.5.4.11': 'organizationalUnitName',
  '2.5.4.12': 'title',
  '2.5.4.42': 'givenName',
  '2.5.4.43': 'initials',
  '2.5.4.4': 'surname',
  '2.5.4.5': 'serialNumber',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'domainComponent',
  '0.9.2342.19200300.100.1.1': 'userID',
};

const SIG_ALGO_OID_MAP = {
  '1.2.840.113549.1.1.2': 'md2WithRSAEncryption',
  '1.2.840.113549.1.1.3': 'md4WithRSAEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption',
  '1.2.840.10040.4.3': 'sha1WithDSA',
  '2.16.840.1.101.3.4.3.1': 'dsa_sha224',
  '2.16.840.1.101.3.4.3.2': 'dsa_sha256',
  '1.2.840.10045.4.1': 'ecdsa_with_sha1',
  '1.2.840.10045.4.3.1': 'ecdsa_with_sha224',
  '1.2.840.10045.4.3.2': 'ecdsa_with_sha256',
  '1.2.840.10045.4.3.3': 'ecdsa_with_sha384',
  '1.2.840.10045.4.3.4': 'ecdsa_with_sha512',
  '1.3.14.3.2.29': 'sha1WithRSAEncryption',
  '1.3.101.112': 'ed25519',
  '1.3.101.113': 'ed448',
};

const SCT_EXTENSION_OID = '1.3.6.1.4.1.11129.2.4.2';

const EXT_OID_NAME_MAP = {
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.18': 'issuerAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.30': 'nameConstraints',
  '2.5.29.31': 'cRLDistributionPoints',
  '2.5.29.32': 'certificatePolicies',
  '2.5.29.33': 'policyMappings',
  '2.5.29.35': 'authorityKeyIdentifier',
  '2.5.29.36': 'policyConstraints',
  '2.5.29.37': 'extendedKeyUsage',
  '2.5.29.54': 'inhibitAnyPolicy',
  '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  '1.3.6.1.5.5.7.1.11': 'subjectInfoAccess',
  '2.5.29.9': 'subjectDirectoryAttributes',
  '2.5.29.20': 'cRLNumber',
  '2.5.29.21': 'cRLReason',
  '2.5.29.27': 'baseCRLNumber',
  '2.5.29.28': 'issuingDistributionPoint',
  '2.5.29.29': 'certificateIssuer',
  '2.5.29.46': 'freshestCRL',
  '1.3.6.1.5.5.7.48.1.5': 'ocspNonce',
  [SCT_EXTENSION_OID]: 'signedCertificateTimestampList',
};

const EXT_KEY_USAGE_OID_MAP = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.5': 'ipsecEndSystem',
  '1.3.6.1.5.5.7.3.6': 'ipsecTunnel',
  '1.3.6.1.5.5.7.3.7': 'ipsecUser',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'ocspSigning',
  '1.3.6.1.5.5.7.3.10': 'dvcs',
  '1.3.6.1.5.5.7.3.11': 'sbgpCertAAServerAuth',
  '1.3.6.1.5.5.7.3.12': 'scvpResponder',
  '1.3.6.1.5.5.7.3.13': 'pkixTLSClientAuth',
  '1.3.6.1.5.5.7.3.14': 'pkixTLSServerAuth',
  '1.3.6.1.5.5.7.3.15': 'pkixTLSWebClientAuth',
  '1.3.6.1.5.5.7.3.16': 'pkixTLSSmartCardLogon',
  '2.5.29.37.0': 'anyExtendedKeyUsage',
};

const OBSOLETE_SIGNATURE_ALGORITHMS = new Set([
  'md2WithRSAEncryption',
  'md4WithRSAEncryption',
  'md5WithRSAEncryption',
  'sha1WithRSAEncryption',
  'sha1WithDSA',
  'ecdsa_with_sha1',
]);

const RECOGNIZED_CRITICAL_EXTENSIONS = new Set([
  '2.5.29.15',
  '2.5.29.19',
  '2.5.29.17',
  '2.5.29.30',
  '2.5.29.32',
  '2.5.29.33',
  '2.5.29.36',
  '2.5.29.54',
  '2.5.29.28',
  '1.3.6.1.5.5.7.1.14',
]);

const KeyStrength = {
  WEAK: 'weak',
  MODERATE: 'moderate',
  STRONG: 'strong',
  EXCELLENT: 'excellent',
};

const RevocationStatus = {
  GOOD: 'good',
  REVOKED: 'revoked',
  UNKNOWN: 'unknown',
};

module.exports = {
  SCT_EXTENSION_OID,
  OID_NAME_MAP,
  SIG_ALGO_OID_MAP,
  EXT_OID_NAME_MAP,
  EXT_KEY_USAGE_OID_MAP,
  OBSOLETE_SIGNATURE_ALGORITHMS,
  RECOGNIZED_CRITICAL_EXTENSIONS,
  KeyStrength,
  RevocationStatus,
};
