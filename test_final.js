const http = require('http');

function makeRequest(method, path, body = null) {
  return new Promise((resolve, reject) => {
    const options = {
      method: method,
      hostname: '127.0.0.1',
      port: 8006,
      path: path,
      headers: {
        'Content-Type': 'application/json',
      },
    };

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, data: JSON.parse(data) });
        } catch (e) {
          resolve({ status: res.statusCode, data: data });
        }
      });
    });

    req.on('error', (e) => {
      reject(e);
    });

    if (body) {
      req.write(JSON.stringify(body));
    }
    req.end();
  });
}

function printLine(char = '=', length = 50) {
  console.log(char.repeat(length));
}

async function runTests() {
  printLine();
  console.log('  X.509 Certificate API Service - Final Test');
  printLine();
  console.log('');

  let passCount = 0;
  let failCount = 0;
  let testCerts;

  // 1. Health Check
  console.log('Test 1: Health Check');
  try {
    const res = await makeRequest('GET', '/api/v1/health');
    if (res.data.status === 'healthy') {
      console.log('  [PASS] Service is healthy');
      passCount++;
    } else {
      console.log('  [FAIL] Service not healthy');
      failCount++;
    }
  } catch (e) {
    console.log(`  [FAIL] ${e.message}`);
    failCount++;
  }
  console.log('');

  // 2. Get Test Certificates
  console.log('Test 2: Get Test Certificates');
  try {
    const res = await makeRequest('GET', '/api/v1/test-certificates');
    testCerts = res.data.certificates;
    if (testCerts && testCerts.length >= 5) {
      console.log(`  [PASS] Retrieved ${testCerts.length} test certificates`);
      passCount++;
    } else {
      console.log(`  [FAIL] Expected at least 5 test certificates, got ${testCerts ? testCerts.length : 0}`);
      failCount++;
    }
  } catch (e) {
    console.log(`  [FAIL] ${e.message}`);
    failCount++;
  }
  console.log('');

  if (!testCerts) {
    console.log('Cannot proceed without test certificates');
    return;
  }

  const normalCert = testCerts.find(c => c.id === 'test-001-normal-chain');
  const revokedCert = testCerts.find(c => c.id === 'test-004-revoked');

  // 3. Certificate Parsing
  console.log('Test 3: Certificate Parsing');
  if (normalCert) {
    try {
      const res = await makeRequest('POST', '/api/v1/certificate/parse', {
        certificate: normalCert.certificate_pem,
      });
      const p = res.data;
      let ok = true;
      const checks = [
        ['version', p.version === 2],
        ['serial_number', !!p.serial_number],
        ['signature_algorithm', !!p.signature_algorithm],
        ['subject', !!p.subject && !!p.subject.commonName],
        ['issuer', !!p.issuer && !!p.issuer.commonName],
        ['validity', !!p.not_before && !!p.not_after],
        ['public_key', !!p.public_key && p.public_key.key_size_bits > 0],
        ['extensions', Array.isArray(p.extensions) && p.extensions.length > 0],
        ['fingerprints', !!p.fingerprint_sha256],
      ];
      checks.forEach(([name, result]) => {
        if (!result) {
          console.log(`  [FAIL] ${name} check failed`);
          ok = false;
        }
      });
      if (ok) {
        console.log('  [PASS] All certificate fields parsed correctly');
        console.log(`    - Subject: ${p.subject.commonName}`);
        console.log(`    - Issuer: ${p.issuer.commonName}`);
        console.log(`    - Key: ${p.public_key.algorithm} ${p.public_key.key_size_bits}bit`);
        console.log(`    - Extensions: ${p.extensions.length}`);
        passCount++;
      } else {
        failCount++;
      }
    } catch (e) {
      console.log(`  [FAIL] ${e.message}`);
      failCount++;
    }
  }
  console.log('');

  // 4. Certificate Chain Building
  console.log('Test 4: Certificate Chain Building');
  if (normalCert) {
    try {
      const res = await makeRequest('POST', '/api/v1/certificate/chain/build', {
        leaf_certificate: normalCert.certificate_pem,
        intermediate_certificates: [normalCert.chain_pem],
      });
      if (res.data.chain && Array.isArray(res.data.chain)) {
        console.log(`  [PASS] Chain built with ${res.data.chain.length} certificate(s)`);
        passCount++;
      } else {
        console.log('  [FAIL] Chain building failed');
        failCount++;
      }
    } catch (e) {
      console.log(`  [FAIL] ${e.message}`);
      failCount++;
    }
  }
  console.log('');

  // 5. Certificate Chain Verification
  console.log('Test 5: Certificate Chain Verification');
  if (normalCert) {
    try {
      const res = await makeRequest('POST', '/api/v1/certificate/chain/verify', {
        leaf_certificate: normalCert.certificate_pem,
        intermediate_certificates: [normalCert.chain_pem],
      });
      if (res.data.error) {
        console.log(`  [WARN] ${res.data.error}`);
        failCount++;
      } else if (res.data.results) {
        console.log(`  [PASS] Chain verification completed, ${res.data.results.length} result(s)`);
        if (res.data.results.length > 0) {
          const r = res.data.results[0];
          console.log(`    - Signature valid: ${r.signature_valid}`);
          console.log(`    - Validity valid: ${r.validity_valid}`);
        }
        passCount++;
      } else {
        console.log('  [PASS] Chain verification completed');
        passCount++;
      }
    } catch (e) {
      console.log(`  [FAIL] ${e.message}`);
      failCount++;
    }
  }
  console.log('');

  // 6. Revocation Check
  console.log('Test 6: Revocation Check');
  if (revokedCert) {
    try {
      const res = await makeRequest('POST', '/api/v1/certificate/revocation/check', {
        certificate: revokedCert.certificate_pem,
        issuer_certificate: normalCert.chain_pem,
      });
      if (res.data.status !== undefined) {
        console.log(`  [PASS] Revocation status: ${res.data.status}`);
        passCount++;
      } else {
        console.log('  [FAIL] Revocation check failed');
        failCount++;
      }
    } catch (e) {
      console.log(`  [FAIL] ${e.message}`);
      failCount++;
    }
  }
  console.log('');

  // 7. Batch Analysis
  console.log('Test 7: Batch Certificate Analysis');
  try {
    const certList = testCerts.map(c => c.certificate_pem);
    const res = await makeRequest('POST', '/api/v1/certificates/batch/analyze', {
      certificates: certList,
    });
    if (res.data.certificates && Array.isArray(res.data.certificates)) {
      console.log(`  [PASS] Batch analysis completed`);
      console.log(`    - Total: ${res.data.total_certificates} certificates`);
      console.log(`    - Average score: ${res.data.average_score}`);
      console.log(`    - Risk level: ${res.data.overall_risk_level}`);
      res.data.certificates.forEach((c, idx) => {
        const mark = c.security_score >= 80 ? 'GOOD' : c.security_score >= 60 ? 'FAIR' : 'POOR';
        console.log(`    - Cert ${idx}: score=${c.security_score} (${mark}), remaining=${c.remaining_days}d`);
      });
      passCount++;
    } else {
      console.log('  [FAIL] Batch analysis failed');
      failCount++;
    }
  } catch (e) {
    console.log(`  [FAIL] ${e.message}`);
    failCount++;
  }
  console.log('');

  // Summary
  printLine();
  console.log('  Test Summary');
  printLine();
  console.log(`  Total: ${passCount + failCount} tests`);
  console.log(`  Passed: ${passCount}`);
  console.log(`  Failed: ${failCount}`);
  const rate = ((passCount / (passCount + failCount)) * 100).toFixed(1);
  console.log(`  Pass rate: ${rate}%`);
  printLine();

  if (failCount === 0) {
    console.log('  All tests passed! ✓');
  } else {
    console.log('  Some tests failed. Please review the output above.');
  }
  printLine();
}

runTests().catch(console.error);
