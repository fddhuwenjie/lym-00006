const crypto = require('crypto');
const forge = require('node-forge');
const MerkleTree = require('./merkle_tree');
const { pemToDer, bufferToHex, hexToBuffer } = require('./utils');

const LOG_VERSION = 0;
const CERTIFICATE_TIMESTAMP_TYPE = 0;
const TREE_HASH_LEAF_TYPE = 0;

class CertificateTransparencyLog {
  constructor() {
    this._initializeKeys();
    this.merkleTree = new MerkleTree();
    this.entries = [];
    this.sthHistory = [];
    this.logId = this._computeLogId();
  }

  _initializeKeys() {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
  }

  _computeLogId() {
    const spkiDer = this.publicKey.export({ type: 'spki', format: 'der' });
    return crypto.createHash('sha256').update(spkiDer).digest();
  }

  _serializeMerkleTreeLeaf(leafInput) {
    const { version, merkleLeafType, timestamp, entryType, certificate, extensions } = leafInput;

    const certBuf = Buffer.from(certificate);
    const extBuf = Buffer.from(extensions || '', 'hex');

    let offset = 0;
    const buf = Buffer.alloc(1 + 1 + 8 + 2 + 3 + certBuf.length + 2 + extBuf.length);

    buf[offset] = version; offset += 1;
    buf[offset] = merkleLeafType; offset += 1;

    buf.writeBigUInt64BE(BigInt(timestamp), offset); offset += 8;

    buf.writeUInt16BE(entryType, offset); offset += 2;

    buf.writeUIntBE(certBuf.length, offset, 3); offset += 3;
    certBuf.copy(buf, offset); offset += certBuf.length;

    buf.writeUInt16BE(extBuf.length, offset); offset += 2;
    if (extBuf.length > 0) {
      extBuf.copy(buf, offset); offset += extBuf.length;
    }

    return buf.slice(0, offset);
  }

  _serializeSignedCertificateTimestamp(sct) {
    const { version, logId, timestamp, extensions, signature } = sct;
    const extBuf = Buffer.from(extensions || '', 'hex');
    const sigBuf = Buffer.from(signature, 'hex');

    const totalLen = 1 + 32 + 8 + 2 + extBuf.length + 2 + sigBuf.length;
    const buf = Buffer.alloc(totalLen);
    let offset = 0;

    buf[offset] = version; offset += 1;

    logId.copy(buf, offset); offset += 32;

    buf.writeBigUInt64BE(BigInt(timestamp), offset); offset += 8;

    buf.writeUInt16BE(extBuf.length, offset); offset += 2;
    if (extBuf.length > 0) {
      extBuf.copy(buf, offset); offset += extBuf.length;
    }

    buf.writeUInt16BE(sigBuf.length, offset); offset += 2;
    sigBuf.copy(buf, offset); offset += sigBuf.length;

    return buf.slice(0, offset);
  }

  _serializeDigitallySigned(signatureData) {
    const { hashAlgorithm, signatureAlgorithm, signature } = signatureData;
    const sigBuf = Buffer.from(signature, 'hex');

    const buf = Buffer.alloc(1 + 1 + 2 + sigBuf.length);
    let offset = 0;

    buf[offset] = hashAlgorithm; offset += 1;
    buf[offset] = signatureAlgorithm; offset += 1;
    buf.writeUInt16BE(sigBuf.length, offset); offset += 2;
    sigBuf.copy(buf, offset); offset += sigBuf.length;

    return buf.slice(0, offset);
  }

  _serializeTreeHeadSignature(data) {
    const { version, signatureType, timestamp, treeSize, sha256RootHash } = data;

    const buf = Buffer.alloc(1 + 1 + 8 + 8 + 32);
    let offset = 0;

    buf[offset] = version; offset += 1;
    buf[offset] = signatureType; offset += 1;

    buf.writeBigUInt64BE(BigInt(timestamp), offset); offset += 8;
    buf.writeBigUInt64BE(BigInt(treeSize), offset); offset += 8;

    sha256RootHash.copy(buf, offset); offset += 32;

    return buf.slice(0, offset);
  }

  _sign(data) {
    const sign = crypto.createSign('sha256');
    sign.update(data);
    const signature = sign.sign(this.privateKey);

    return {
      hashAlgorithm: 4,
      signatureAlgorithm: 3,
      signature: signature.toString('hex'),
    };
  }

  _verifySignature(data, signatureObj) {
    const verify = crypto.createVerify('sha256');
    verify.update(data);
    const signature = Buffer.from(signatureObj.signature, 'hex');
    return verify.verify(this.publicKey, signature);
  }

  submitCertificate(certificateData, format = 'pem') {
    let certDer;
    if (format === 'pem') {
      certDer = pemToDer(certificateData);
    } else if (format === 'der') {
      certDer = typeof certificateData === 'string'
        ? Buffer.from(certificateData, 'base64')
        : Buffer.from(certificateData);
    } else {
      throw new Error(`Unsupported format: ${format}`);
    }

    const timestamp = Date.now();
    const extensions = '';

    const leafInput = {
      version: LOG_VERSION,
      merkleLeafType: TREE_HASH_LEAF_TYPE,
      timestamp: timestamp,
      entryType: CERTIFICATE_TIMESTAMP_TYPE,
      certificate: certDer,
      extensions: extensions,
    };

    const merkleLeaf = this._serializeMerkleTreeLeaf(leafInput);
    const leafIndex = this.merkleTree.addLeaf(merkleLeaf);

    const sctDataForSign = Buffer.concat([
      Buffer.from([LOG_VERSION, CERTIFICATE_TIMESTAMP_TYPE]),
      (() => {
        const b = Buffer.alloc(8);
        b.writeBigUInt64BE(BigInt(timestamp), 0);
        return b;
      })(),
      (() => {
        const b = Buffer.alloc(2);
        b.writeUInt16BE(CERTIFICATE_TIMESTAMP_TYPE, 0);
        return b;
      })(),
      (() => {
        const b = Buffer.alloc(3);
        b.writeUIntBE(certDer.length, 0, 3);
        return b;
      })(),
      certDer,
      (() => {
        const b = Buffer.alloc(2);
        b.writeUInt16BE(0, 0);
        return b;
      })(),
    ]);

    const signature = this._sign(sctDataForSign);
    const digitallySigned = this._serializeDigitallySigned(signature);

    const sct = {
      version: LOG_VERSION,
      log_id: this.logId.toString('hex'),
      timestamp: timestamp,
      extensions: extensions,
      signature: digitallySigned.toString('hex'),
      leaf_index: leafIndex,
    };

    this.entries.push({
      leaf_index: leafIndex,
      certificate_der: certDer.toString('hex'),
      merkle_leaf: merkleLeaf.toString('hex'),
      timestamp: timestamp,
      sct: sct,
    });

    this._updateSTH();

    return {
      sct: sct,
      leaf_index: leafIndex,
    };
  }

  _updateSTH() {
    const treeSize = this.merkleTree.getSize();
    const rootHash = this.merkleTree.getRoot();
    const timestamp = Date.now();

    const treeHeadData = {
      version: LOG_VERSION,
      signatureType: 1,
      timestamp: timestamp,
      treeSize: treeSize,
      sha256RootHash: rootHash,
    };

    const serialized = this._serializeTreeHeadSignature(treeHeadData);
    const signature = this._sign(serialized);
    const digitallySigned = this._serializeDigitallySigned(signature);

    const sth = {
      tree_size: treeSize,
      timestamp: timestamp,
      sha256_root_hash: rootHash.toString('hex'),
      tree_head_signature: digitallySigned.toString('hex'),
      signature_obj: signature,
    };

    this.sthHistory.push(sth);
    return sth;
  }

  getSTH() {
    if (this.sthHistory.length === 0) {
      return this._updateSTH();
    }
    return this.sthHistory[this.sthHistory.length - 1];
  }

  getSTHConsistency(firstSize, secondSize) {
    return this.merkleTree.getConsistencyProof(firstSize, secondSize).map(h => h.toString('hex'));
  }

  getAuditProofByIndex(leafIndex, treeSize = null) {
    const actualSize = treeSize !== null ? treeSize : this.merkleTree.getSize();
    const proof = this.merkleTree.getAuditProof(leafIndex, actualSize);
    const leafHash = this.merkleTree.getLeafHash(leafIndex);

    return {
      leaf_index: leafIndex,
      leaf_hash: leafHash.toString('hex'),
      tree_size: actualSize,
      audit_path: proof.map(h => h.toString('hex')),
    };
  }

  getAuditProofByHash(leafHash, treeSize = null) {
    const hashBuf = typeof leafHash === 'string' ? Buffer.from(leafHash, 'hex') : leafHash;
    const { index, proof } = this.merkleTree.getAuditProofByHash(hashBuf, treeSize);
    const actualSize = treeSize !== null ? treeSize : this.merkleTree.getSize();

    return {
      leaf_index: index,
      leaf_hash: hashBuf.toString('hex'),
      tree_size: actualSize,
      audit_path: proof.map(h => h.toString('hex')),
    };
  }

  getEntries(start, end) {
    if (start < 0 || end >= this.entries.length || start > end) {
      throw new Error('Invalid entry range');
    }
    return this.entries.slice(start, end + 1).map(entry => ({
      leaf_input: entry.merkle_leaf,
      extra_data: entry.certificate_der,
    }));
  }

  getEntryAndProof(leafIndex, treeSize) {
    const auditProof = this.getAuditProofByIndex(leafIndex, treeSize);
    const entry = this.entries[leafIndex];
    return {
      leaf_input: entry.merkle_leaf,
      extra_data: entry.certificate_der,
      audit_path: auditProof.audit_path,
    };
  }

  verifySCT(sct, certificateData, format = 'pem') {
    let certDer;
    if (format === 'pem') {
      certDer = pemToDer(certificateData);
    } else if (format === 'der') {
      certDer = typeof certificateData === 'string'
        ? Buffer.from(certificateData, 'base64')
        : Buffer.from(certificateData);
    } else {
      throw new Error(`Unsupported format: ${format}`);
    }

    if (sct.log_id !== this.logId.toString('hex')) {
      return {
        valid: false,
        reason: 'SCT log_id does not match this log',
      };
    }

    const signatureBuf = Buffer.from(sct.signature, 'hex');
    const hashAlgorithm = signatureBuf[0];
    const signatureAlgorithm = signatureBuf[1];
    const sigLen = signatureBuf.readUInt16BE(2);
    const signature = signatureBuf.slice(4, 4 + sigLen).toString('hex');

    const sctDataForSign = Buffer.concat([
      Buffer.from([sct.version || LOG_VERSION, CERTIFICATE_TIMESTAMP_TYPE]),
      (() => {
        const b = Buffer.alloc(8);
        b.writeBigUInt64BE(BigInt(sct.timestamp), 0);
        return b;
      })(),
      (() => {
        const b = Buffer.alloc(2);
        b.writeUInt16BE(CERTIFICATE_TIMESTAMP_TYPE, 0);
        return b;
      })(),
      (() => {
        const b = Buffer.alloc(3);
        b.writeUIntBE(certDer.length, 0, 3);
        return b;
      })(),
      certDer,
      (() => {
        const extLen = sct.extensions ? Buffer.from(sct.extensions, 'hex').length : 0;
        const b = Buffer.alloc(2);
        b.writeUInt16BE(extLen, 0);
        return b;
      })(),
    ]);

    const signatureObj = {
      hashAlgorithm,
      signatureAlgorithm,
      signature,
    };

    const signatureValid = this._verifySignature(sctDataForSign, signatureObj);
    if (!signatureValid) {
      return {
        valid: false,
        reason: 'SCT signature verification failed',
      };
    }

    let inTree = false;
    let leafIndex = -1;
    const leafInput = {
      version: LOG_VERSION,
      merkleLeafType: TREE_HASH_LEAF_TYPE,
      timestamp: sct.timestamp,
      entryType: CERTIFICATE_TIMESTAMP_TYPE,
      certificate: certDer,
      extensions: sct.extensions || '',
    };
    const merkleLeaf = this._serializeMerkleTreeLeaf(leafInput);
    const leafHash = MerkleTree.hashLeaf(merkleLeaf);

    for (let i = 0; i < this.merkleTree.leaves.length; i++) {
      if (this.merkleTree.leaves[i].equals(leafHash)) {
        inTree = true;
        leafIndex = i;
        break;
      }
    }

    const sth = this.getSTH();
    const rootHash = Buffer.from(sth.sha256_root_hash, 'hex');

    let proofValid = false;
    if (inTree) {
      const proof = this.merkleTree.getAuditProof(leafIndex, sth.tree_size);
      proofValid = MerkleTree.verifyAuditProof(
        leafHash,
        proof,
        rootHash,
        leafIndex,
        sth.tree_size
      );
    }

    return {
      valid: signatureValid && inTree && proofValid,
      signature_valid: signatureValid,
      in_tree: inTree,
      proof_valid: proofValid,
      leaf_index: leafIndex >= 0 ? leafIndex : null,
      leaf_hash: leafHash.toString('hex'),
      reason: !signatureValid ? 'SCT signature verification failed'
        : !inTree ? 'Certificate not found in log tree'
        : !proofValid ? 'Audit proof verification failed'
        : 'SCT is valid',
    };
  }

  verifySTH(sth) {
    const treeHeadData = {
      version: LOG_VERSION,
      signatureType: 1,
      timestamp: sth.timestamp,
      treeSize: sth.tree_size,
      sha256RootHash: Buffer.from(sth.sha256_root_hash, 'hex'),
    };

    const serialized = this._serializeTreeHeadSignature(treeHeadData);

    const signatureBuf = Buffer.from(sth.tree_head_signature, 'hex');
    const hashAlgorithm = signatureBuf[0];
    const signatureAlgorithm = signatureBuf[1];
    const sigLen = signatureBuf.readUInt16BE(2);
    const signature = signatureBuf.slice(4, 4 + sigLen).toString('hex');

    const signatureObj = {
      hashAlgorithm,
      signatureAlgorithm,
      signature,
    };

    return this._verifySignature(serialized, signatureObj);
  }

  getLogInfo() {
    return {
      log_id: this.logId.toString('hex'),
      public_key: this.publicKeyPem,
      tree_size: this.merkleTree.getSize(),
      root_hash: this.merkleTree.getRoot().toString('hex'),
      sth_count: this.sthHistory.length,
      entry_count: this.entries.length,
    };
  }
}

const ctLog = new CertificateTransparencyLog();

module.exports = {
  CertificateTransparencyLog,
  ctLog,
};
