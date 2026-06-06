const express = require('express');
const cors = require('cors');
const { parseCertificate, loadCertificate } = require('./cert_parser');
const { buildCertificateChain } = require('./cert_chain_builder');
const { verifyCertificateChain } = require('./cert_chain_verifier');
const { checkRevocation, initMockRevocationData } = require('./revocation_checker');
const { analyzeCertificates } = require('./batch_analyzer');
const {
  getTestCertificates,
  getTestCertificateById,
  generateAllTestCertificates,
} = require('./test_certificates');

const app = express();
const PORT = process.env.PORT || 8006;

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

let initialized = false;

async function initialize() {
  if (initialized) return;
  initMockRevocationData();
  generateAllTestCertificates();
  initialized = true;
  console.log('服务初始化完成');
}

app.get('/', (req, res) => {
  res.json({
    name: 'X.509 证书解析与吊销验证 API',
    version: '1.0.0',
    endpoints: {
      'POST /api/v1/certificate/parse': '解析证书',
      'POST /api/v1/certificate/chain/build': '构建证书链',
      'POST /api/v1/certificate/chain/verify': '验证证书链',
      'POST /api/v1/certificate/revocation/check': '检查证书吊销状态',
      'POST /api/v1/certificates/batch/analyze': '批量分析证书',
      'GET /api/v1/test-certificates': '获取所有测试证书',
      'GET /api/v1/test-certificates/{cert_id}': '根据 ID 获取测试证书',
      'GET /api/v1/health': '健康检查',
      'GET /api/v1/init': '手动初始化',
    },
  });
});

app.get('/api/v1/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    version: '1.0.0',
  });
});

app.get('/api/v1/init', async (req, res) => {
  try {
    await initialize();
    res.json({ status: 'initialized', timestamp: new Date().toISOString() });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/v1/certificate/parse', async (req, res) => {
  try {
    const { certificate, format = 'pem' } = req.body;
    if (!certificate) {
      return res.status(400).json({ error: '证书数据不能为空' });
    }

    const parsed = parseCertificate(certificate, format);
    res.json(parsed);
  } catch (e) {
    res.status(400).json({ error: `证书解析失败: ${e.message}` });
  }
});

app.post('/api/v1/certificate/chain/build', async (req, res) => {
  try {
    const { leaf_certificate, intermediate_certificates = [], format = 'pem' } = req.body;
    if (!leaf_certificate) {
      return res.status(400).json({ error: '叶子证书数据不能为空' });
    }

    const result = buildCertificateChain({
      leaf_certificate,
      intermediate_certificates,
      format,
    });

    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `证书链构建失败: ${e.message}` });
  }
});

app.post('/api/v1/certificate/chain/verify', async (req, res) => {
  try {
    const { leaf_certificate, intermediate_certificates = [], format = 'pem' } = req.body;
    if (!leaf_certificate) {
      return res.status(400).json({ error: '叶子证书数据不能为空' });
    }

    const result = verifyCertificateChain({
      leaf_certificate,
      intermediate_certificates,
      format,
    });

    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `证书链验证失败: ${e.message}` });
  }
});

app.post('/api/v1/certificate/revocation/check', async (req, res) => {
  try {
    const { certificate, format = 'pem', prefer_ocsp = true } = req.body;
    if (!certificate) {
      return res.status(400).json({ error: '证书数据不能为空' });
    }

    const cert = loadCertificate(certificate, format);

    let crlUrls = [];
    let ocspUrls = [];

    try {
      const cdpExt = cert.getExtension('cRLDistributionPoints');
      if (cdpExt) {
        const { parseCrlDistributionPoints } = require('./cert_parser');
        const cdps = parseCrlDistributionPoints(cdpExt);
        for (const cdp of cdps) {
          if (cdp.urls) {
            crlUrls = crlUrls.concat(cdp.urls);
          }
        }
      }
    } catch (e) {}

    try {
      const aiaExt = cert.getExtension('authorityInfoAccess');
      if (aiaExt) {
        const { parseAuthorityInfoAccess } = require('./cert_parser');
        ocspUrls = parseAuthorityInfoAccess(aiaExt);
      }
    } catch (e) {}

    const result = checkRevocation(cert, crlUrls, ocspUrls, prefer_ocsp);
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `吊销检查失败: ${e.message}` });
  }
});

app.post('/api/v1/certificates/batch/analyze', async (req, res) => {
  try {
    const {
      certificates,
      format = 'pem',
      expiring_days_threshold = 30,
      check_revocation_status = false,
    } = req.body;

    if (!certificates || !Array.isArray(certificates)) {
      return res.status(400).json({ error: '证书列表不能为空且必须是数组' });
    }

    const result = analyzeCertificates(
      certificates,
      format,
      expiring_days_threshold,
      check_revocation_status
    );

    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `批量分析失败: ${e.message}` });
  }
});

app.get('/api/v1/test-certificates', async (req, res) => {
  try {
    await initialize();
    const certs = getTestCertificates();
    res.json({
      count: certs.length,
      certificates: certs,
    });
  } catch (e) {
    res.status(500).json({ error: `获取测试证书失败: ${e.message}` });
  }
});

app.get('/api/v1/test-certificates/:cert_id', async (req, res) => {
  try {
    await initialize();
    const certId = req.params.cert_id;
    const cert = getTestCertificateById(certId);

    if (!cert) {
      return res.status(404).json({ error: `未找到 ID 为 ${certId} 的测试证书` });
    }

    res.json(cert);
  } catch (e) {
    res.status(500).json({ error: `获取测试证书失败: ${e.message}` });
  }
});

app.use((err, req, res, next) => {
  console.error('服务器错误:', err);
  res.status(500).json({ error: '服务器内部错误', message: err.message });
});

app.use((req, res) => {
  res.status(404).json({ error: '接口不存在', path: req.path });
});

initialize().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`==========================================`);
    console.log(`  X.509 证书 API 服务已启动`);
    console.log(`  监听端口: ${PORT}`);
    console.log(`  服务地址: http://localhost:${PORT}`);
    console.log(`  健康检查: http://localhost:${PORT}/api/v1/health`);
    console.log(`==========================================`);
  });
}).catch(e => {
  console.error('服务启动失败:', e);
  process.exit(1);
});
