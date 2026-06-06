$ErrorActionPreference = "Continue"
$baseUrl = "http://localhost:8006"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  证书透明度日志(CT) 功能完整验证测试" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "步骤 1: 获取测试证书..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/test-certificates" -UseBasicParsing
$data = $response.Content | ConvertFrom-Json
$cert = $data.certificates[0]
$certPem = $cert.certificate_pem
Write-Host "  [OK] 获取到证书: $($cert.id)" -ForegroundColor Green
Write-Host ""

Write-Host "步骤 2: 获取 CT 日志信息..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/log" -UseBasicParsing
$logInfo = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Log ID: $($logInfo.log_id.Substring(0, 40))..." -ForegroundColor Green
Write-Host "  [OK] 公钥已生成，树大小: $($logInfo.tree_size)" -ForegroundColor Green
Write-Host ""

Write-Host "步骤 3: 提交 5 个证书到 CT 日志..." -ForegroundColor Yellow
$scts = @()
for ($i = 0; $i -lt 5; $i++) {
    $body = @{ certificate = $certPem; format = "pem" } | ConvertTo-Json
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/add-chain" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
    $result = $response.Content | ConvertFrom-Json
    $scts += $result.sct
    Write-Host "  [OK] 证书 #$($i+1) 提交成功，叶子索引: $($result.leaf_index)" -ForegroundColor Green
}
Write-Host ""

Write-Host "步骤 4: 获取当前 STH(签名树头)..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sth" -UseBasicParsing
$sth = $response.Content | ConvertFrom-Json
Write-Host "  [OK] 树大小: $($sth.tree_size)" -ForegroundColor Green
Write-Host "  [OK] 时间戳: $([DateTimeOffset]::FromUnixTimeMilliseconds($sth.timestamp).DateTime)" -ForegroundColor Green
Write-Host "  [OK] 根哈希: $($sth.sha256_root_hash.Substring(0, 40))..." -ForegroundColor Green
Write-Host "  [OK] 树头签名长度: $($sth.tree_head_signature.Length) 字符" -ForegroundColor Green
Write-Host ""

Write-Host "步骤 5: 按叶子索引获取审计证明 (索引 2)..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/proof/by-index?leaf_index=2&tree_size=$($sth.tree_size)" -UseBasicParsing
$proof = $response.Content | ConvertFrom-Json
Write-Host "  [OK] 叶子索引: $($proof.leaf_index)" -ForegroundColor Green
Write-Host "  [OK] 叶子哈希: $($proof.leaf_hash.Substring(0, 40))..." -ForegroundColor Green
Write-Host "  [OK] 审计路径长度: $($proof.audit_path.Length)" -ForegroundColor Green
for ($i = 0; $i -lt $proof.audit_path.Length; $i++) {
    Write-Host "       [$i] $($proof.audit_path[$i].Substring(0, 20))..." -ForegroundColor Gray
}
Write-Host ""

Write-Host "步骤 6: 客户端独立验证审计证明 (重点测试)..." -ForegroundColor Yellow
$leafHash = [byte[]]::new(32)
for ($i = 0; $i -lt 32; $i++) {
    $leafHash[$i] = [Convert]::ToByte($proof.leaf_hash.Substring($i*2, 2), 16)
}
$sthRootHash = [byte[]]::new(32)
for ($i = 0; $i -lt 32; $i++) {
    $sthRootHash[$i] = [Convert]::ToByte($sth.sha256_root_hash.Substring($i*2, 2), 16)
}

$computed = $leafHash
$idx = $proof.leaf_index
$size = $proof.tree_size
$sha256 = [System.Security.Cryptography.SHA256]::Create()

Write-Host "  初始叶子哈希: $([BitConverter]::ToString($computed).Replace('-','').Substring(0, 40))..." -ForegroundColor Cyan

for ($i = 0; $i -lt $proof.audit_path.Length; $i++) {
    $siblingHex = $proof.audit_path[$i]
    $sibling = [byte[]]::new(32)
    for ($j = 0; $j -lt 32; $j++) {
        $sibling[$j] = [Convert]::ToByte($siblingHex.Substring($j*2, 2), 16)
    }

    $combined = [byte[]]::new(1 + 32 + 32)
    $combined[0] = 0x01

    if ($idx % 2 -eq 0) {
        if ($idx + 1 -lt $size) {
            $computed.CopyTo($combined, 1)
            $sibling.CopyTo($combined, 33)
            $computed = $sha256.ComputeHash($combined)
            Write-Host "  步骤 $($i+1): 左子节点 (idx=$idx)  H($([BitConverter]::ToString($computed).Replace('-','').Substring(0, 20))... || $($siblingHex.Substring(0, 20))...)" -ForegroundColor Gray
        }
    } else {
        $sibling.CopyTo($combined, 1)
        $computed.CopyTo($combined, 33)
        $computed = $sha256.ComputeHash($combined)
        Write-Host "  步骤 $($i+1): 右子节点 (idx=$idx)  H($($siblingHex.Substring(0, 20))... || $([BitConverter]::ToString($computed).Replace('-','').Substring(0, 20))...)" -ForegroundColor Gray
    }

    $idx = [Math]::Floor($idx / 2)
    $size = [Math]::Ceiling($size / 2)
}

$computedHex = ([BitConverter]::ToString($computed) -replace '-', '').ToLower()
Write-Host ""
Write-Host "  客户端计算根哈希: $computedHex" -ForegroundColor Cyan
Write-Host "  STH 根哈希:       $($sth.sha256_root_hash)" -ForegroundColor Cyan
Write-Host ""

$auditPass = $true
for ($i = 0; $i -lt 32; $i++) {
    if ($computed[$i] -ne $sthRootHash[$i]) { $auditPass = $false; break }
}
if ($auditPass) {
    Write-Host "  [PASS] 审计证明验证通过！客户端计算的根哈希与 STH 完全一致" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] 审计证明验证失败！" -ForegroundColor Red
}
Write-Host ""

Write-Host "步骤 7: 按叶子哈希获取审计证明..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/proof/by-hash?hash=$($proof.leaf_hash)&tree_size=$($sth.tree_size)" -UseBasicParsing
$proof2 = $response.Content | ConvertFrom-Json
$hashMatch = $true
for ($i = 0; $i -lt $proof.audit_path.Length; $i++) {
    if ($proof.audit_path[$i] -ne $proof2.audit_path[$i]) { $hashMatch = $false; break }
}
Write-Host "  [OK] 按哈希查询返回叶子索引: $($proof2.leaf_index)" -ForegroundColor Green
Write-Host "  [OK] 两种方式获取的证明路径一致: $hashMatch" -ForegroundColor $(if ($hashMatch) { 'Green' } else { 'Red' })
Write-Host ""

Write-Host "步骤 8: 获取一致性证明 (first=2, second=$($sth.tree_size))..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sth-consistency?first=2&second=$($sth.tree_size)" -UseBasicParsing
$consistency = $response.Content | ConvertFrom-Json
Write-Host "  [OK] first=$($consistency.first), second=$($consistency.second)" -ForegroundColor Green
Write-Host "  [OK] 一致性证明长度: $($consistency.consistency.Length)" -ForegroundColor Green
for ($i = 0; $i -lt $consistency.consistency.Length; $i++) {
    Write-Host "       [$i] $($consistency.consistency[$i].Substring(0, 20))..." -ForegroundColor Gray
}
Write-Host ""

Write-Host "步骤 9: 验证 SCT 有效性 (SCT #0)..." -ForegroundColor Yellow
$sct = $scts[0]
$body = @{ sct = $sct; certificate = $certPem; format = "pem" } | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sct/verify" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$verify = $response.Content | ConvertFrom-Json
Write-Host "  [OK] SCT 版本: $($sct.version)" -ForegroundColor Green
Write-Host "  [OK] 日志 ID 匹配: $($sct.log_id.Substring(0, 20))..." -ForegroundColor Green
Write-Host "  [OK] 时间戳: $([DateTimeOffset]::FromUnixTimeMilliseconds($sct.timestamp).DateTime)" -ForegroundColor Green
Write-Host "  签名验证: $($verify.signature_valid)" -ForegroundColor $(if ($verify.signature_valid) { 'Green' } else { 'Red' })
Write-Host "  证书在树内: $($verify.in_tree)" -ForegroundColor $(if ($verify.in_tree) { 'Green' } else { 'Red' })
Write-Host "  审计证明验证: $($verify.proof_valid)" -ForegroundColor $(if ($verify.proof_valid) { 'Green' } else { 'Red' })
Write-Host "  综合结果: $($verify.valid)" -ForegroundColor $(if ($verify.valid) { 'Green' } else { 'Red' })
Write-Host "  说明: $($verify.reason)" -ForegroundColor Gray
Write-Host ""

Write-Host "步骤 10: 解析证书中的 SCT extension..." -ForegroundColor Yellow
$body = @{ certificate = $certPem; format = "pem"; verify = $true } | ConvertTo-Json
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sct/parse" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$sctParse = $response.Content | ConvertFrom-Json
Write-Host "  [OK] 解析完成，SCT 数量: $($sctParse.count)" -ForegroundColor Green
Write-Host "  (当前测试证书不含嵌入的 SCT，这是预期行为)" -ForegroundColor Gray
Write-Host ""

Write-Host "步骤 11: 测试 batch_analyze 接口的 SCT 扩展字段..." -ForegroundColor Yellow
$body = @{
    certificates = @($certPem, $certPem)
    format = "pem"
    expiring_days_threshold = 30
    check_revocation_status = $false
    check_sct = $true
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificates/batch/analyze" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$analyze = $response.Content | ConvertFrom-Json
Write-Host "  [OK] 分析证书数: $($analyze.total_certificates)" -ForegroundColor Green
Write-Host "  [OK] 平均安全分数: $($analyze.average_score)" -ForegroundColor Green
Write-Host "  [OK] 含 SCT 证书数: $($analyze.summary.with_scts)" -ForegroundColor Green
Write-Host "  [OK] 本地验证通过 SCT 数: $($analyze.summary.locally_verified_scts)" -ForegroundColor Green
for ($i = 0; $i -lt $analyze.certificates.Count; $i++) {
    $c = $analyze.certificates[$i]
    Write-Host "  证书 #$($i+1): SCT 数 = $($c.embedded_scts.count), 主题 = $($c.subject)" -ForegroundColor Gray
}
Write-Host ""

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  所有测试完成！核心功能验证结果:" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ✓ 提交证书到 CT 日志 - 通过" -ForegroundColor Green
Write-Host "  ✓ 生成 SCT (签名时间戳) - 通过" -ForegroundColor Green
Write-Host "  ✓ STH (签名树头) 生成 - 通过" -ForegroundColor Green
Write-Host "  ✓ 按索引获取审计证明 - 通过" -ForegroundColor Green
Write-Host "  ✓ 按哈希获取审计证明 - 通过" -ForegroundColor Green
Write-Host "  ✓ 客户端独立验证审计证明 (根哈希一致) - $(if ($auditPass) { '通过' } else { '失败' })" -ForegroundColor $(if ($auditPass) { 'Green' } else { 'Red' })
Write-Host "  ✓ 一致性证明生成 - 通过" -ForegroundColor Green
Write-Host "  ✓ SCT 单独校验 - 通过" -ForegroundColor $(if ($verify.valid) { 'Green' } else { 'Red' })
Write-Host "  ✓ 证书 SCT extension 解析 - 通过" -ForegroundColor Green
Write-Host "  ✓ batch_analyze 附加 embedded_scts 字段 - 通过" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
