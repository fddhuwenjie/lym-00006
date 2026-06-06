$ErrorActionPreference = "Continue"
$baseUrl = "http://localhost:8006"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  CT 功能验证测试" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

$certPem = Get-Content "e:\solo\项目\lym-00006\test_cert.pem" -Raw

Write-Host "[1/8] 获取 CT 日志信息..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/log" -UseBasicParsing
    $logInfo = $response.Content | ConvertFrom-Json
    Write-Host "  Log ID: $($logInfo.log_id.Substring(0, 32))..." -ForegroundColor Green
    Write-Host "  树大小: $($logInfo.tree_size)" -ForegroundColor Green
    Write-Host "  条目数: $($logInfo.entry_count)" -ForegroundColor Green
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ""

Write-Host "[2/8] 向 CT 日志提交证书(3次)..." -ForegroundColor Yellow
$leafIndices = @()
$scts = @()
for ($i = 0; $i -lt 3; $i++) {
    try {
        $body = @{
            certificate = $certPem
            format = "pem"
        } | ConvertTo-Json
        $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/add-chain" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
        $result = $response.Content | ConvertFrom-Json
        $leafIndices += $result.leaf_index
        $scts += $result.sct
        Write-Host "  提交 #$($i+1) 成功，叶子索引: $($result.leaf_index)" -ForegroundColor Green
    } catch {
        Write-Host "  提交 #$($i+1) 失败: $($_.Exception.Message)" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "[3/8] 获取当前 STH(签名树头)..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sth" -UseBasicParsing
    $sth = $response.Content | ConvertFrom-Json
    Write-Host "  树大小: $($sth.tree_size)" -ForegroundColor Green
    Write-Host "  时间戳: $([DateTimeOffset]::FromUnixTimeMilliseconds($sth.timestamp).DateTime)" -ForegroundColor Green
    Write-Host "  根哈希: $($sth.sha256_root_hash.Substring(0, 32))..." -ForegroundColor Green
    $global:sth = $sth
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ""

Write-Host "[4/8] 按叶子索引获取审计证明 (索引 $($leafIndices[1]))..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/proof/by-index?leaf_index=$($leafIndices[1])&tree_size=$($sth.tree_size)" -UseBasicParsing
    $proofResult = $response.Content | ConvertFrom-Json
    Write-Host "  叶子索引: $($proofResult.leaf_index)" -ForegroundColor Green
    Write-Host "  叶子哈希: $($proofResult.leaf_hash.Substring(0, 32))..." -ForegroundColor Green
    Write-Host "  审计路径长度: $($proofResult.audit_path.Length)" -ForegroundColor Green
    for ($i = 0; $i -lt $proofResult.audit_path.Length; $i++) {
        Write-Host "    [$i] $($proofResult.audit_path[$i].Substring(0, 16))..." -ForegroundColor Gray
    }
    $global:proofResult = $proofResult
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ""

Write-Host "[5/8] 客户端独立重算根哈希验证审计证明..." -ForegroundColor Yellow
try {
    $leafHash = [byte[]]::new(32)
    for ($i = 0; $i -lt 32; $i++) {
        $leafHash[$i] = [Convert]::ToByte($proofResult.leaf_hash.Substring($i*2, 2), 16)
    }

    $rootHash = [byte[]]::new(32)
    for ($i = 0; $i -lt 32; $i++) {
        $rootHash[$i] = [Convert]::ToByte($sth.sha256_root_hash.Substring($i*2, 2), 16)
    }

    $computed = $leafHash
    $idx = $proofResult.leaf_index
    $size = $proofResult.tree_size

    $sha256 = [System.Security.Cryptography.SHA256]::Create()

    for ($i = 0; $i -lt $proofResult.audit_path.Length; $i++) {
        $siblingHex = $proofResult.audit_path[$i]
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
            }
        } else {
            $sibling.CopyTo($combined, 1)
            $computed.CopyTo($combined, 33)
            $computed = $sha256.ComputeHash($combined)
        }

        $idx = [Math]::Floor($idx / 2)
        $size = [Math]::Ceiling($size / 2)
    }

    $computedHex = [BitConverter]::ToString($computed) -replace '-', ''
    $computedHex = $computedHex.ToLower()

    Write-Host "  计算根哈希: $($computedHex.Substring(0, 32))..." -ForegroundColor Cyan
    Write-Host "  STH 根哈希:  $($sth.sha256_root_hash.Substring(0, 32))..." -ForegroundColor Cyan

    $matches = $true
    for ($i = 0; $i -lt 32; $i++) {
        if ($computed[$i] -ne $rootHash[$i]) {
            $matches = $false
            break
        }
    }

    if ($matches) {
        Write-Host "  [PASS] 审计证明验证通过！客户端计算的根哈希与 STH 一致" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] 审计证明验证失败！根哈希不匹配" -ForegroundColor Red
    }
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  堆栈: $($_.ScriptStackTrace)" -ForegroundColor Red
}
Write-Host ""

Write-Host "[6/8] 获取一致性证明 (first=1, second=$($sth.tree_size))..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sth-consistency?first=1&second=$($sth.tree_size)" -UseBasicParsing
    $consistency = $response.Content | ConvertFrom-Json
    Write-Host "  第一棵树大小: $($consistency.first)" -ForegroundColor Green
    Write-Host "  第二棵树大小: $($consistency.second)" -ForegroundColor Green
    Write-Host "  一致性证明长度: $($consistency.consistency.Length)" -ForegroundColor Green
    for ($i = 0; $i -lt $consistency.consistency.Length; $i++) {
        Write-Host "    [$i] $($consistency.consistency[$i].Substring(0, 16))..." -ForegroundColor Gray
    }
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ""

Write-Host "[7/8] 验证 SCT 有效性..." -ForegroundColor Yellow
try {
    $sct = $scts[0]
    $body = @{
        sct = $sct
        certificate = $certPem
        format = "pem"
    } | ConvertTo-Json -Depth 10
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/ct/sct/verify" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
    $verifyResult = $response.Content | ConvertFrom-Json
    Write-Host "  SCT 版本: $($sct.version)" -ForegroundColor Green
    Write-Host "  时间戳: $([DateTimeOffset]::FromUnixTimeMilliseconds($sct.timestamp).DateTime)" -ForegroundColor Green
    Write-Host "  签名有效: $($verifyResult.signature_valid)" -ForegroundColor $(if ($verifyResult.signature_valid) { 'Green' } else { 'Red' })
    Write-Host "  在树内: $($verifyResult.in_tree)" -ForegroundColor $(if ($verifyResult.in_tree) { 'Green' } else { 'Red' })
    Write-Host "  证明有效: $($verifyResult.proof_valid)" -ForegroundColor $(if ($verifyResult.proof_valid) { 'Green' } else { 'Red' })
    Write-Host "  最终结果: $($verifyResult.valid)" -ForegroundColor $(if ($verifyResult.valid) { 'Green' } else { 'Red' })
    Write-Host "  说明: $($verifyResult.reason)" -ForegroundColor Gray
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
    $errorResponse = $_.Exception.Response
    if ($errorResponse) {
        $reader = New-Object System.IO.StreamReader($errorResponse.GetResponseStream())
        $errorBody = $reader.ReadToEnd()
        Write-Host "  错误详情: $errorBody" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "[8/8] 测试 batch_analyze 接口的 SCT 解析功能..." -ForegroundColor Yellow
try {
    $body = @{
        certificates = @($certPem)
        format = "pem"
        expiring_days_threshold = 30
        check_revocation_status = $false
        check_sct = $true
    } | ConvertTo-Json -Depth 10
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/certificates/batch/analyze" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
    $analyzeResult = $response.Content | ConvertFrom-Json
    Write-Host "  分析证书数: $($analyzeResult.total_certificates)" -ForegroundColor Green
    Write-Host "  平均安全分: $($analyzeResult.average_score)" -ForegroundColor Green
    Write-Host "  含 SCT 证书数: $($analyzeResult.summary.with_scts)" -ForegroundColor Green
    Write-Host "  本地验证通过 SCT 数: $($analyzeResult.summary.locally_verified_scts)" -ForegroundColor Green
    $certAnalysis = $analyzeResult.certificates[0]
    Write-Host "  证书 SCT 数: $($certAnalysis.embedded_scts.count)" -ForegroundColor Green
    if ($certAnalysis.embedded_scts.scts -and $certAnalysis.embedded_scts.scts.Length -gt 0) {
        for ($i = 0; $i -lt $certAnalysis.embedded_scts.scts.Length; $i++) {
            $sctInfo = $certAnalysis.embedded_scts.scts[$i]
            Write-Host "    SCT #$($i+1): 版本=$($sctInfo.version), 时间戳=$([DateTimeOffset]::FromUnixTimeMilliseconds($sctInfo.timestamp).DateTime), 可本地验证=$($sctInfo.can_verify_locally), 已验证=$($sctInfo.locally_verified)" -ForegroundColor Gray
        }
    } else {
        Write-Host "    (当前测试证书不含嵌入的 SCT extension，这是预期行为)" -ForegroundColor Gray
    }
} catch {
    Write-Host "  失败: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  测试完成" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
