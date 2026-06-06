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
const { ctLog } = require('./ct_log');
const { verifyEmbeddedSCTs, getEmbeddedSCTs } = require('./sct_parser');
const {
  createDefaultPolicies,
  addPolicy,
  getPolicy,
  getAllPolicies,
  deletePolicy,
  updatePolicy,
  evaluateCertificate,
  evaluateBatchSites,
  generateExpiryCalendar,
} = require('./compliance_policy');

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
  createDefaultPolicies();
  initialized = true;
  console.log('服务初始化完成');
}

app.get('/', (req, res) => {
  res.json({
    name: 'X.509 证书解析与吊销验证 API',
    version: '2.0.0',
    features: [
      '证书解析',
      '证书链构建与验证',
      '吊销状态检查',
      '批量分析',
      '证书透明度日志(CT)',
      '证书生命周期巡检',
      '策略合规扫描',
      '过期日历',
    ],
    endpoints: {
      'POST /api/v1/certificate/parse': '解析证书',
      'POST /api/v1/certificate/chain/build': '构建证书链',
      'POST /api/v1/certificate/chain/verify': '验证证书链',
      'POST /api/v1/certificate/revocation/check': '检查证书吊销状态',
      'POST /api/v1/certificates/batch/analyze': '批量分析证书(含SCT解析)',
      'GET /api/v1/test-certificates': '获取所有测试证书',
      'GET /api/v1/test-certificates/{cert_id}': '根据 ID 获取测试证书',
      'GET /api/v1/health': '健康检查',
      'GET /api/v1/init': '手动初始化',
      'GET /api/v1/ct/log': '获取CT日志基本信息',
      'POST /api/v1/ct/add-chain': '向CT日志提交证书',
      'GET /api/v1/ct/sth': '获取当前STH(签名树头)',
      'GET /api/v1/ct/sth-consistency': '获取STH一致性证明',
      'GET /api/v1/ct/proof/by-index': '按叶子索引获取审计证明',
      'GET /api/v1/ct/proof/by-hash': '按叶子哈希获取审计证明',
      'POST /api/v1/ct/sct/verify': '验证SCT有效性',
      'POST /api/v1/ct/sct/parse': '解析证书中嵌入的SCT列表',
      'GET /api/v1/compliance/policies': '获取所有合规策略',
      'GET /api/v1/compliance/policies/{name}': '获取指定合规策略',
      'POST /api/v1/compliance/policies': '创建新的合规策略',
      'PUT /api/v1/compliance/policies/{name}': '更新指定合规策略',
      'DELETE /api/v1/compliance/policies/{name}': '删除指定合规策略',
      'POST /api/v1/compliance/audit/certificate': '单证书合规巡检',
      'POST /api/v1/compliance/audit/batch': '批量站点合规巡检',
      'POST /api/v1/compliance/calendar': '证书过期日历',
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
      check_sct = true,
    } = req.body;

    if (!certificates || !Array.isArray(certificates)) {
      return res.status(400).json({ error: '证书列表不能为空且必须是数组' });
    }

    const result = analyzeCertificates(
      certificates,
      format,
      expiring_days_threshold,
      check_revocation_status,
      check_sct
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

app.get('/api/v1/ct/log', (req, res) => {
  try {
    const info = ctLog.getLogInfo();
    res.json(info);
  } catch (e) {
    res.status(500).json({ error: `获取CT日志信息失败: ${e.message}` });
  }
});

app.post('/api/v1/ct/add-chain', async (req, res) => {
  try {
    const { certificate, certificates, format = 'pem' } = req.body;

    if (certificate) {
      const result = ctLog.submitCertificate(certificate, format);
      res.json({
        status: 'success',
        sct: result.sct,
        leaf_index: result.leaf_index,
      });
      return;
    }

    if (certificates && Array.isArray(certificates)) {
      const results = [];
      for (const cert of certificates) {
        const result = ctLog.submitCertificate(cert, format);
        results.push(result);
      }
      res.json({
        status: 'success',
        count: results.length,
        results: results,
      });
      return;
    }

    res.status(400).json({ error: 'certificate 或 certificates 参数不能为空' });
  } catch (e) {
    res.status(400).json({ error: `提交证书失败: ${e.message}` });
  }
});

app.get('/api/v1/ct/sth', (req, res) => {
  try {
    const sth = ctLog.getSTH();
    res.json(sth);
  } catch (e) {
    res.status(500).json({ error: `获取STH失败: ${e.message}` });
  }
});

app.get('/api/v1/ct/sth-consistency', (req, res) => {
  try {
    const first = parseInt(req.query.first);
    const second = parseInt(req.query.second);

    if (isNaN(first) || isNaN(second)) {
      return res.status(400).json({ error: 'first 和 second 参数必须是数字' });
    }

    if (first < 0 || second < 0) {
      return res.status(400).json({ error: 'first 和 second 参数必须是非负数' });
    }

    if (first > second) {
      return res.status(400).json({ error: 'first 必须小于等于 second' });
    }

    const proof = ctLog.getSTHConsistency(first, second);
    res.json({
      first,
      second,
      consistency: proof,
    });
  } catch (e) {
    res.status(400).json({ error: `获取一致性证明失败: ${e.message}` });
  }
});

app.get('/api/v1/ct/proof/by-index', (req, res) => {
  try {
    const leaf_index = parseInt(req.query.leaf_index);
    let tree_size = req.query.tree_size ? parseInt(req.query.tree_size) : null;

    if (isNaN(leaf_index)) {
      return res.status(400).json({ error: 'leaf_index 参数必须是数字' });
    }

    if (tree_size !== null && isNaN(tree_size)) {
      return res.status(400).json({ error: 'tree_size 参数必须是数字' });
    }

    const proof = ctLog.getAuditProofByIndex(leaf_index, tree_size);
    res.json(proof);
  } catch (e) {
    res.status(400).json({ error: `获取审计证明失败: ${e.message}` });
  }
});

app.get('/api/v1/ct/proof/by-hash', (req, res) => {
  try {
    const { hash } = req.query;
    let tree_size = req.query.tree_size ? parseInt(req.query.tree_size) : null;

    if (!hash) {
      return res.status(400).json({ error: 'hash 参数不能为空' });
    }

    if (tree_size !== null && isNaN(tree_size)) {
      return res.status(400).json({ error: 'tree_size 参数必须是数字' });
    }

    const proof = ctLog.getAuditProofByHash(hash, tree_size);
    res.json(proof);
  } catch (e) {
    res.status(400).json({ error: `获取审计证明失败: ${e.message}` });
  }
});

app.post('/api/v1/ct/sct/verify', (req, res) => {
  try {
    const { sct, certificate, format = 'pem' } = req.body;

    if (!sct) {
      return res.status(400).json({ error: 'sct 参数不能为空' });
    }

    if (!certificate) {
      return res.status(400).json({ error: 'certificate 参数不能为空' });
    }

    const result = ctLog.verifySCT(sct, certificate, format);
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `SCT验证失败: ${e.message}` });
  }
});

app.post('/api/v1/ct/sct/parse', (req, res) => {
  try {
    const { certificate, format = 'pem', verify = true } = req.body;

    if (!certificate) {
      return res.status(400).json({ error: 'certificate 参数不能为空' });
    }

    let result;
    if (verify) {
      result = verifyEmbeddedSCTs(certificate, format);
    } else {
      const scts = getEmbeddedSCTs(certificate, format);
      result = {
        count: scts.length,
        scts: scts,
      };
    }

    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `解析SCT失败: ${e.message}` });
  }
});

app.get('/api/v1/compliance/policies', (req, res) => {
  try {
    const policies = getAllPolicies();
    res.json({
      count: policies.length,
      policies: policies,
    });
  } catch (e) {
    res.status(500).json({ error: `获取策略列表失败: ${e.message}` });
  }
});

app.get('/api/v1/compliance/policies/:name', (req, res) => {
  try {
    const name = req.params.name;
    const policy = getPolicy(name);
    if (!policy) {
      return res.status(404).json({ error: `策略 ${name} 不存在` });
    }
    res.json(policy);
  } catch (e) {
    res.status(500).json({ error: `获取策略失败: ${e.message}` });
  }
});

app.post('/api/v1/compliance/policies', (req, res) => {
  try {
    const { name, display_name, description, rules } = req.body;
    if (!name) {
      return res.status(400).json({ error: '策略名称不能为空' });
    }
    if (!rules || !Array.isArray(rules)) {
      return res.status(400).json({ error: '规则列表不能为空且必须是数组' });
    }
    const policy = addPolicy({ name, display_name, description, rules });
    res.json({
      status: 'success',
      message: `策略 ${name} 创建成功`,
      policy: policy,
    });
  } catch (e) {
    res.status(400).json({ error: `创建策略失败: ${e.message}` });
  }
});

app.put('/api/v1/compliance/policies/:name', (req, res) => {
  try {
    const name = req.params.name;
    const { display_name, description, rules } = req.body;
    const policy = updatePolicy(name, { display_name, description, rules });
    res.json({
      status: 'success',
      message: `策略 ${name} 更新成功`,
      policy: policy,
    });
  } catch (e) {
    res.status(400).json({ error: `更新策略失败: ${e.message}` });
  }
});

app.delete('/api/v1/compliance/policies/:name', (req, res) => {
  try {
    const name = req.params.name;
    deletePolicy(name);
    res.json({
      status: 'success',
      message: `策略 ${name} 删除成功`,
    });
  } catch (e) {
    res.status(400).json({ error: `删除策略失败: ${e.message}` });
  }
});

app.post('/api/v1/compliance/audit/certificate', async (req, res) => {
  try {
    const { certificate, policy_name, format = 'pem' } = req.body;
    if (!certificate) {
      return res.status(400).json({ error: '证书数据不能为空' });
    }
    if (!policy_name) {
      return res.status(400).json({ error: '策略名称不能为空' });
    }
    const result = evaluateCertificate(certificate, policy_name, format);
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `证书巡检失败: ${e.message}` });
  }
});

app.post('/api/v1/compliance/audit/batch', async (req, res) => {
  try {
    const { sites, policy_name } = req.body;
    if (!sites || !Array.isArray(sites)) {
      return res.status(400).json({ error: '站点列表不能为空且必须是数组' });
    }
    if (!policy_name) {
      return res.status(400).json({ error: '策略名称不能为空' });
    }
    const result = evaluateBatchSites(sites, policy_name);
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `批量巡检失败: ${e.message}` });
  }
});

app.post('/api/v1/compliance/calendar', async (req, res) => {
  try {
    const { certificates, days_ahead = 90, format = 'json' } = req.body;
    if (!certificates || !Array.isArray(certificates)) {
      return res.status(400).json({ error: '证书列表不能为空且必须是数组' });
    }
    const result = generateExpiryCalendar(certificates, days_ahead, format);
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: `生成过期日历失败: ${e.message}` });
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
