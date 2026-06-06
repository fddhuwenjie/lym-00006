$ErrorActionPreference = "Stop"

$baseUrl = "http://localhost:8006"

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  X.509 证书 API 测试脚本" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

$venvPython = Join-Path (Get-Location) "venv\Scripts\python.exe"

Write-Host "正在检查服务状态..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/health" -UseBasicParsing -TimeoutSec 5
    if ($response.StatusCode -ne 200) {
        Write-Error "服务未正常运行，状态码: $($response.StatusCode)"
        exit 1
    }
    Write-Host "服务运行正常" -ForegroundColor Green
    Write-Host ""
} catch {
    Write-Error "无法连接到服务，请先启动服务: .\start_server.ps1"
    exit 1
}

Write-Host "测试 1: 获取测试证书列表" -ForegroundColor Yellow
$testCertsResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/test-certificates" -UseBasicParsing
$testCerts = ($testCertsResponse.Content | ConvertFrom-Json)
Write-Host "  获取到 $($testCerts.count) 个测试证书" -ForegroundColor Green
foreach ($cert in $testCerts.certificates) {
    Write-Host "    - $($cert.id): $($cert.name)" -ForegroundColor Gray
}
Write-Host ""

$normalCert = $testCerts.certificates | Where-Object { $_.id -eq "test-001-normal-chain" }
$expiredCert = $testCerts.certificates | Where-Object { $_.id -eq "test-002-expired" }
$obsoleteCert = $testCerts.certificates | Where-Object { $_.id -eq "test-003-obsolete-sig" }
$revokedCert = $testCerts.certificates | Where-Object { $_.id -eq "test-004-revoked" }
$ncViolationCert = $testCerts.certificates | Where-Object { $_.id -eq "test-005-name-constraint-violation" }
$weakCert = $testCerts.certificates | Where-Object { $_.id -eq "test-006-weak-key-expiring-soon" }

Write-Host "测试 2: 解析正常证书 (PEM 格式)" -ForegroundColor Yellow
$parseBody = @{
    certificate = $normalCert.certificate_pem
    format = "pem"
} | ConvertTo-Json
$parseResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/parse" -Method POST -Body $parseBody -ContentType "application/json" -UseBasicParsing
$parsedCert = ($parseResponse.Content | ConvertFrom-Json)
Write-Host "  证书版本: V$($parsedCert.version)" -ForegroundColor Green
Write-Host "  序列号: $($parsedCert.serial_number)" -ForegroundColor Green
Write-Host "  签名算法: $($parsedCert.signature_algorithm)" -ForegroundColor Green
Write-Host "  主体: CN=$($parsedCert.subject.commonName)" -ForegroundColor Green
Write-Host "  颁发者: CN=$($parsedCert.issuer.commonName)" -ForegroundColor Green
Write-Host "  有效期: $($parsedCert.not_before) 到 $($parsedCert.not_after)" -ForegroundColor Green
Write-Host "  剩余有效天数: $($parsedCert.remaining_days) 天" -ForegroundColor Green
Write-Host "  公钥算法: $($parsedCert.public_key.algorithm) ($($parsedCert.public_key.key_size_bits) 位)" -ForegroundColor Green
Write-Host "  SHA-256 指纹: $($parsedCert.fingerprint_sha256.Substring(0, 40))..." -ForegroundColor Green
Write-Host "  扩展数量: $($parsedCert.extensions.Count)" -ForegroundColor Green
Write-Host ""

Write-Host "测试 3: 解析证书 (DER 格式)" -ForegroundColor Yellow
$derCert = & $venvPython -c "
import base64
from cryptography import x509
cert = '''$($normalCert.certificate_pem)'''
cert_bytes = cert.encode()
x509_cert = x509.load_pem_x509_certificate(cert_bytes)
der_bytes = x509_cert.public_bytes(x509.Encoding.DER)
print(base64.b64encode(der_bytes).decode())
"
$parseBodyDER = @{
    certificate = $derCert
    format = "der"
} | ConvertTo-Json
$parseResponseDER = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/parse" -Method POST -Body $parseBodyDER -ContentType "application/json" -UseBasicParsing
$parsedCertDER = ($parseResponseDER.Content | ConvertFrom-Json)
if ($parsedCertDER.serial_number -eq $parsedCert.serial_number) {
    Write-Host "  DER 格式解析成功，序列号一致" -ForegroundColor Green
} else {
    Write-Host "  DER 格式解析失败，序列号不一致" -ForegroundColor Red
}
Write-Host ""

Write-Host "测试 4: 构建证书链 (正常链)" -ForegroundColor Yellow
$chainParts = $normalCert.chain_pem -split "-----END CERTIFICATE-----"
$leafPem = $chainParts[0] + "-----END CERTIFICATE-----`n"
$intermediatePem = $chainParts[1] + "-----END CERTIFICATE-----`n"
$rootPem = $chainParts[2] + "-----END CERTIFICATE-----"

$buildBody = @{
    leaf_certificate = $leafPem
    intermediate_certificates = @($intermediatePem, $rootPem)
    format = "pem"
} | ConvertTo-Json -Depth 10
$buildResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/chain/build" -Method POST -Body $buildBody -ContentType "application/json" -UseBasicParsing
$buildResult = ($buildResponse.Content | ConvertFrom-Json)
Write-Host "  构建成功: $($buildResult.success)" -ForegroundColor Green
Write-Host "  证书链长度: $($buildResult.chain.Count)" -ForegroundColor Green
for ($i = 0; $i -lt $buildResult.chain.Count; $i++) {
    $c = $buildResult.chain[$i]
    Write-Host "    [$i] 主体: CN=$($c.subject.commonName), 颁发者: CN=$($c.issuer.commonName)" -ForegroundColor Gray
}
Write-Host ""

Write-Host "测试 5: 验证证书链 (正常链)" -ForegroundColor Yellow
$verifyResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/chain/verify" -Method POST -Body $buildBody -ContentType "application/json" -UseBasicParsing
$verifyResult = ($verifyResponse.Content | ConvertFrom-Json)
Write-Host "  验证结果: $($verifyResult.success)" -ForegroundColor $(if ($verifyResult.success) { "Green" } else { "Red" })
foreach ($step in $verifyResult.steps) {
    Write-Host "  步骤 $($step.index): 主体 CN=$($step.subject -replace '.*CN=([^,]+).*','`$1')" -ForegroundColor Gray
    Write-Host "    签名有效: $($step.signature_valid) $(if ($step.signature_error) { " - $($step.signature_error)" } else { "" })" -ForegroundColor Gray
    Write-Host "    有效期有效: $($step.validity_valid) $(if ($step.validity_error) { " - $($step.validity_error)" } else { "" })" -ForegroundColor Gray
    Write-Host "    路径长度: $($step.path_length_valid) $(if ($step.path_length_error) { " - $($step.path_length_error)" } else { "" })" -ForegroundColor Gray
    Write-Host "    名称约束: $($step.name_constraints_valid) $(if ($step.name_constraints_error) { " - $($step.name_constraints_error)" } else { "" })" -ForegroundColor Gray
    Write-Host "    关键扩展: $($step.critical_extensions_valid) $(if ($step.critical_extensions_error) { " - $($step.critical_extensions_error)" } else { "" })" -ForegroundColor Gray
    Write-Host "    全部通过: $($step.all_checks_passed)" -ForegroundColor $(if ($step.all_checks_passed) { "Gray" } else { "Red" })
}
Write-Host ""

Write-Host "测试 6: 验证证书链 (过期证书)" -ForegroundColor Yellow
$expiredChainParts = $expiredCert.chain_pem -split "-----END CERTIFICATE-----"
$expiredLeafPem = $expiredChainParts[0] + "-----END CERTIFICATE-----`n"
$expiredBuildBody = @{
    leaf_certificate = $expiredLeafPem
    intermediate_certificates = @($intermediatePem, $rootPem)
    format = "pem"
} | ConvertTo-Json -Depth 10
$expiredVerifyResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/chain/verify" -Method POST -Body $expiredBuildBody -ContentType "application/json" -UseBasicParsing
$expiredVerifyResult = ($expiredVerifyResponse.Content | ConvertFrom-Json)
Write-Host "  验证结果: $($expiredVerifyResult.success)" -ForegroundColor $(if ($expiredVerifyResult.success) { "Green" } else { "Red" })
foreach ($step in $expiredVerifyResult.steps) {
    if ($step.validity_error) {
        Write-Host "  有效期错误: $($step.validity_error)" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "测试 7: 吊销检查 (已吊销证书)" -ForegroundColor Yellow
$revocationBody = @{
    certificate = $revokedCert.certificate_pem
    format = "pem"
    prefer_ocsp = $true
} | ConvertTo-Json
$revocationResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/revocation/check" -Method POST -Body $revocationBody -ContentType "application/json" -UseBasicParsing
$revocationResult = ($revocationResponse.Content | ConvertFrom-Json)
Write-Host "  吊销状态: $($revocationResult.status)" -ForegroundColor $(if ($revocationResult.status -eq "revoked") { "Red" } else { "Green" })
Write-Host "  检查方法: $($revocationResult.check_method)" -ForegroundColor Green
if ($revocationResult.revoked_at) {
    Write-Host "  吊销时间: $($revocationResult.revoked_at)" -ForegroundColor Red
}
if ($revocationResult.reason) {
    Write-Host "  吊销原因: $($revocationResult.reason)" -ForegroundColor Red
}
Write-Host ""

Write-Host "测试 8: 吊销检查 (正常证书)" -ForegroundColor Yellow
$revocationBodyNormal = @{
    certificate = $normalCert.certificate_pem
    format = "pem"
    prefer_ocsp = $true
} | ConvertTo-Json
$revocationResponseNormal = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/revocation/check" -Method POST -Body $revocationBodyNormal -ContentType "application/json" -UseBasicParsing
$revocationResultNormal = ($revocationResponseNormal.Content | ConvertFrom-Json)
Write-Host "  吊销状态: $($revocationResultNormal.status)" -ForegroundColor $(if ($revocationResultNormal.status -eq "good") { "Green" } else { "Red" })
Write-Host "  检查方法: $($revocationResultNormal.check_method)" -ForegroundColor Green
Write-Host ""

Write-Host "测试 9: 验证证书链 (名称约束违规)" -ForegroundColor Yellow
$ncChainParts = $ncViolationCert.chain_pem -split "-----END CERTIFICATE-----"
$ncLeafPem = $ncChainParts[0] + "-----END CERTIFICATE-----`n"
$ncIntermediatePem = $ncChainParts[1] + "-----END CERTIFICATE-----`n"
$ncBuildBody = @{
    leaf_certificate = $ncLeafPem
    intermediate_certificates = @($ncIntermediatePem, $rootPem)
    format = "pem"
} | ConvertTo-Json -Depth 10
$ncVerifyResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/chain/verify" -Method POST -Body $ncBuildBody -ContentType "application/json" -UseBasicParsing
$ncVerifyResult = ($ncVerifyResponse.Content | ConvertFrom-Json)
Write-Host "  验证结果: $($ncVerifyResult.success)" -ForegroundColor $(if ($ncVerifyResult.success) { "Green" } else { "Red" })
foreach ($step in $ncVerifyResult.steps) {
    if ($step.name_constraints_error) {
        Write-Host "  名称约束错误: $($step.name_constraints_error)" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "测试 10: 批量分析证书" -ForegroundColor Yellow
$allCerts = @(
    $normalCert.certificate_pem,
    $expiredCert.certificate_pem,
    $obsoleteCert.certificate_pem,
    $revokedCert.certificate_pem,
    $weakCert.certificate_pem
)
$batchBody = @{
    certificates = $allCerts
    format = "pem"
    expiring_days_threshold = 30
    check_revocation_status = $true
} | ConvertTo-Json -Depth 10
$batchResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificates/batch/analyze" -Method POST -Body $batchBody -ContentType "application/json" -UseBasicParsing
$batchResult = ($batchResponse.Content | ConvertFrom-Json)
Write-Host "  总证书数: $($batchResult.total_certificates)" -ForegroundColor Green
Write-Host "  平均安全评分: $($batchResult.average_score)" -ForegroundColor Green
Write-Host "  整体风险等级: $($batchResult.overall_risk_level)" -ForegroundColor $(if ($batchResult.overall_risk_level -eq "低风险") { "Green" } elseif ($batchResult.overall_risk_level -eq "中风险") { "Yellow" } else { "Red" })
Write-Host "  统计摘要:" -ForegroundColor Gray
foreach ($key in $batchResult.summary.PSObject.Properties.Name) {
    Write-Host "    $key`: $($batchResult.summary.$key)" -ForegroundColor Gray
}
Write-Host ""
Write-Host "  各证书分析结果:" -ForegroundColor Gray
foreach ($cert in $batchResult.certificates) {
    $color = "Gray"
    if ($cert.security_score -ge 70) { $color = "Green" }
    elseif ($cert.security_score -ge 50) { $color = "Yellow" }
    else { $color = "Red" }
    Write-Host "    - $($cert.subject): 评分=$($cert.security_score) ($($cert.security_level)), 剩余天数=$($cert.remaining_days), 密钥强度=$($cert.key_strength)" -ForegroundColor $color
    if ($cert.issues.Count -gt 0) {
        foreach ($issue in $cert.issues) {
            Write-Host "      * $issue" -ForegroundColor Red
        }
    }
}
Write-Host ""

Write-Host "测试 11: 构建证书链 (缺少中间证书)" -ForegroundColor Yellow
$missingBuildBody = @{
    leaf_certificate = $leafPem
    intermediate_certificates = @()
    format = "pem"
} | ConvertTo-Json -Depth 10
$missingBuildResponse = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificate/chain/build" -Method POST -Body $missingBuildBody -ContentType "application/json" -UseBasicParsing
$missingBuildResult = ($missingBuildResponse.Content | ConvertFrom-Json)
Write-Host "  构建成功: $($missingBuildResult.success)" -ForegroundColor $(if ($missingBuildResult.success) { "Green" } else { "Red" })
if ($missingBuildResult.missing_issuers.Count -gt 0) {
    Write-Host "  缺失的颁发者:" -ForegroundColor Red
    foreach ($missing in $missingBuildResult.missing_issuers) {
        Write-Host "    - $missing" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  所有测试完成！" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
