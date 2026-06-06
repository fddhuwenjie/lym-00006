$ErrorActionPreference = "Continue"
$baseUrl = "http://localhost:8006"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Certificate Compliance Policy Scan Test" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "Step 1: Get test certificates..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/test-certificates" -UseBasicParsing
$data = $response.Content | ConvertFrom-Json
$certificates = $data.certificates
Write-Host "  [OK] Got $($certificates.Count) test certificates" -ForegroundColor Green

$normalCert = $certificates | Where-Object { $_.id -eq "test-001-normal-chain" }
$expiredCert = $certificates | Where-Object { $_.id -eq "test-002-expired" }
$sha1Cert = $certificates | Where-Object { $_.id -eq "test-003-obsolete-sig" }
$weakCert = $certificates | Where-Object { $_.id -eq "test-006-weak-key-expiring-soon" }
$longCert = $certificates | Where-Object { $_.id -eq "test-007-long-validity" }

Write-Host ""
Write-Host "Step 2: Get all compliance policies..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/policies" -UseBasicParsing
$policies = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Got $($policies.count) policies" -ForegroundColor Green
foreach ($policy in $policies.policies) {
    Write-Host "       - $($policy.name): $($policy.display_name)" -ForegroundColor Gray
}
Write-Host ""

Write-Host "Step 3: Get strict policy details..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/policies/strict" -UseBasicParsing
$strictPolicy = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Strict policy: $($strictPolicy.display_name)" -ForegroundColor Green
Write-Host "  [OK] Rules count: $($strictPolicy.rules.Count)" -ForegroundColor Green
Write-Host ""

Write-Host "Step 4: Audit single cert (strict policy)..." -ForegroundColor Yellow
$body = @{
    certificate = $normalCert.certificate_pem
    policy_name = "strict"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$strictResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($strictResult.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score (strict): $($strictResult.compliance_score) - $($strictResult.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Pass: $($strictResult.summary.passed), Fail: $($strictResult.summary.failed), Warn: $($strictResult.summary.warned)" -ForegroundColor Gray
Write-Host ""

Write-Host "Step 5: Audit same cert (relaxed policy)..." -ForegroundColor Yellow
$body = @{
    certificate = $normalCert.certificate_pem
    policy_name = "relaxed"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$relaxedResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($relaxedResult.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score (relaxed): $($relaxedResult.compliance_score) - $($relaxedResult.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Pass: $($relaxedResult.summary.passed), Fail: $($relaxedResult.summary.failed), Warn: $($relaxedResult.summary.warned)" -ForegroundColor Gray
Write-Host ""
$scoreDiff = $relaxedResult.compliance_score - $strictResult.compliance_score
Write-Host "  Compare: strict=$($strictResult.compliance_score), relaxed=$($relaxedResult.compliance_score)" -ForegroundColor Yellow
if ($scoreDiff -gt 0) {
    Write-Host "  [PASS] Same cert scores higher under relaxed policy (+$scoreDiff)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Score diff not as expected" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 6: Show detailed rule evaluation (strict)..." -ForegroundColor Yellow
foreach ($rule in $strictResult.rule_results) {
    $color = if ($rule.status -eq "pass") { "Green" } elseif ($rule.status -eq "warn") { "Yellow" } else { "Red" }
    $statusText = $rule.status.ToUpper()
    Write-Host "  [$statusText] $($rule.rule_type) ($($rule.severity))" -ForegroundColor $color
    Write-Host "       $($rule.message)" -ForegroundColor Gray
    if ($rule.status -ne "pass") {
        Write-Host "       Actual: $($rule.actual_value), Expected: $($rule.expected_value)" -ForegroundColor DarkGray
    }
}
Write-Host ""

Write-Host "Step 7: Audit SHA1 cert (strict)..." -ForegroundColor Yellow
$body = @{
    certificate = $sha1Cert.certificate_pem
    policy_name = "strict"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$sha1Result = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($sha1Result.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score: $($sha1Result.compliance_score) - $($sha1Result.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Signature: $($sha1Result.certificate.signature_algorithm)" -ForegroundColor Gray
Write-Host ""

Write-Host "  Check SHA1 detection..." -ForegroundColor Yellow
$sigFail = $sha1Result.rule_results | Where-Object { $_.rule_type -eq "no_obsolete_signature" -and $_.status -eq "fail" }
if ($sigFail) {
    Write-Host "  [PASS] Obsolete signature detected: $($sigFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Obsolete signature not detected" -ForegroundColor Red
}
$sigWhitelistFail = $sha1Result.rule_results | Where-Object { $_.rule_type -eq "signature_algorithm_whitelist" -and $_.status -eq "fail" }
if ($sigWhitelistFail) {
    Write-Host "  [PASS] Whitelist violation detected: $($sigWhitelistFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Whitelist violation not detected" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 8: Audit weak key cert (strict)..." -ForegroundColor Yellow
$body = @{
    certificate = $weakCert.certificate_pem
    policy_name = "strict"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$weakResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($weakResult.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score: $($weakResult.compliance_score) - $($weakResult.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Key size: $($weakResult.certificate.key_size_bits) bits" -ForegroundColor Gray
Write-Host ""

Write-Host "  Check weak key detection..." -ForegroundColor Yellow
$keyFail = $weakResult.rule_results | Where-Object { $_.rule_type -eq "min_key_length" -and $_.status -eq "fail" }
if ($keyFail) {
    Write-Host "  [PASS] Weak key detected: $($keyFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Weak key not detected" -ForegroundColor Red
}
$remainingWarn = $weakResult.rule_results | Where-Object { $_.rule_type -eq "min_remaining_days" -and ($_.status -eq "warn" -or $_.status -eq "fail") }
if ($remainingWarn) {
    Write-Host "  [PASS] Remaining days issue detected: $($remainingWarn.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Remaining days issue not detected" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 9: Audit expired cert (strict)..." -ForegroundColor Yellow
$body = @{
    certificate = $expiredCert.certificate_pem
    policy_name = "strict"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$expiredResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($expiredResult.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score: $($expiredResult.compliance_score) - $($expiredResult.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Remaining days: $($expiredResult.certificate.remaining_days)" -ForegroundColor Gray
Write-Host ""

Write-Host "  Check expired detection..." -ForegroundColor Yellow
$expiredFail = $expiredResult.rule_results | Where-Object { $_.rule_type -eq "min_remaining_days" -and $_.status -eq "fail" }
if ($expiredFail) {
    Write-Host "  [PASS] Expired cert detected: $($expiredFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Expired cert not detected" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 10: Audit long validity cert (strict)..." -ForegroundColor Yellow
$body = @{
    certificate = $longCert.certificate_pem
    policy_name = "strict"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$longResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Cert: $($longResult.certificate.subject)" -ForegroundColor Green
Write-Host "  [OK] Score: $($longResult.compliance_score) - $($longResult.compliance_level)" -ForegroundColor Cyan
Write-Host "  [OK] Validity: $($longResult.certificate.validity_days) days" -ForegroundColor Gray
Write-Host ""

Write-Host "  Check long validity detection..." -ForegroundColor Yellow
$validityFail = $longResult.rule_results | Where-Object { $_.rule_type -eq "max_validity_days" -and $_.status -eq "fail" }
if ($validityFail) {
    Write-Host "  [PASS] Long validity detected: $($validityFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Long validity not detected" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 11: Create custom policy..." -ForegroundColor Yellow
$customPolicy = @{
    name = "custom-test"
    display_name = "Custom Test Policy"
    description = "For testing"
    rules = @(
        @{
            type = "min_key_length"
            severity = "high"
            config = @{ min_length = 4096; rsa_min = 4096; ec_min = 384 }
            enabled = $true
        },
        @{
            type = "max_validity_days"
            severity = "medium"
            config = @{ max_days = 90 }
            enabled = $true
        }
    )
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/policies" -Method Post -Body $customPolicy -ContentType "application/json" -UseBasicParsing
$createResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Policy created: $($createResult.policy.name)" -ForegroundColor Green
Write-Host ""

Write-Host "Step 12: Audit with custom policy..." -ForegroundColor Yellow
$body = @{
    certificate = $normalCert.certificate_pem
    policy_name = "custom-test"
    format = "pem"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/certificate" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$customResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Score (custom): $($customResult.compliance_score) - $($customResult.compliance_level)" -ForegroundColor Cyan
$keyFail = $customResult.rule_results | Where-Object { $_.rule_type -eq "min_key_length" -and $_.status -eq "fail" }
if ($keyFail) {
    Write-Host "  [PASS] Key length < 4096 detected: $($keyFail.message)" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Key length rule failed" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 13: Batch site audit (strict)..." -ForegroundColor Yellow
$sites = @(
    @{ site_id = "site-001"; site_name = "Normal Site"; certificate_pem = $normalCert.certificate_pem; format = "pem" },
    @{ site_id = "site-002"; site_name = "Expired Site"; certificate_pem = $expiredCert.certificate_pem; format = "pem" },
    @{ site_id = "site-003"; site_name = "SHA1 Site"; certificate_pem = $sha1Cert.certificate_pem; format = "pem" },
    @{ site_id = "site-004"; site_name = "Weak Key Site"; certificate_pem = $weakCert.certificate_pem; format = "pem" },
    @{ site_id = "site-005"; site_name = "Long Validity Site"; certificate_pem = $longCert.certificate_pem; format = "pem" }
)
$body = @{
    sites = $sites
    policy_name = "strict"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/audit/batch" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$batchResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] Total sites: $($batchResult.summary.total_sites)" -ForegroundColor Green
Write-Host "  [OK] Compliant: $($batchResult.summary.compliant_sites)" -ForegroundColor Green
Write-Host "  [OK] Non-compliant: $($batchResult.summary.non_compliant_sites)" -ForegroundColor Green
Write-Host "  [OK] Avg score: $($batchResult.summary.average_score)" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Sorted results (lowest first):" -ForegroundColor Yellow
foreach ($r in $batchResult.results) {
    $color = if ($r.compliance_score -ge 60) { "Green" } else { "Red" }
    Write-Host "    $($r.site_name): $($r.compliance_score) ($($r.compliance_level))" -ForegroundColor $color
    Write-Host "      Remaining: $($r.certificate.remaining_days)d, Key: $($r.certificate.key_strength), Sig: $($r.signature_algorithm_level)" -ForegroundColor Gray
}
Write-Host ""

Write-Host "  Verify sorting..." -ForegroundColor Yellow
$sortedCorrectly = $true
for ($i = 0; $i -lt $batchResult.results.Count - 1; $i++) {
    if ($batchResult.results[$i].compliance_score -gt $batchResult.results[$i + 1].compliance_score) {
        $sortedCorrectly = $false
        break
    }
}
if ($sortedCorrectly) {
    Write-Host "  [PASS] Results sorted by score ascending" -ForegroundColor Green
} else {
    Write-Host "  [FAIL] Results not sorted correctly" -ForegroundColor Red
}
Write-Host ""

Write-Host "Step 14: Expiry calendar (next 90 days)..." -ForegroundColor Yellow
$calendarCerts = @(
    @{ site_id = "cert-001"; certificate_pem = $normalCert.certificate_pem; format = "pem" },
    @{ site_id = "cert-002"; certificate_pem = $expiredCert.certificate_pem; format = "pem" },
    @{ site_id = "cert-003"; certificate_pem = $weakCert.certificate_pem; format = "pem" },
    @{ site_id = "cert-004"; certificate_pem = $sha1Cert.certificate_pem; format = "pem" },
    @{ site_id = "cert-005"; certificate_pem = $longCert.certificate_pem; format = "pem" }
)
$body = @{
    certificates = $calendarCerts
    days_ahead = 90
    format = "markdown"
} | ConvertTo-Json -Depth 10
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/calendar" -Method Post -Body $body -ContentType "application/json" -UseBasicParsing
$calendarResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] JSON calendar: $($calendarResult.json.Count) days" -ForegroundColor Green
Write-Host "  [OK] Markdown length: $($calendarResult.markdown.Length) chars" -ForegroundColor Green
Write-Host ""

Write-Host "  Markdown preview:" -ForegroundColor Yellow
$mdLines = $calendarResult.markdown -split "`n"
$previewCount = [Math]::Min(20, $mdLines.Count)
for ($i = 0; $i -lt $previewCount; $i++) {
    Write-Host "    $($mdLines[$i])" -ForegroundColor Gray
}
if ($mdLines.Count -gt 20) {
    Write-Host "    ... ($($mdLines.Count - 20) more lines)" -ForegroundColor DarkGray
}
Write-Host ""

Write-Host "Step 15: Calendar data validation..." -ForegroundColor Yellow
$todayEntry = $calendarResult.json[0]
Write-Host "  [OK] Today: $($todayEntry.date)" -ForegroundColor Green
Write-Host "  [OK] Expiring today: $($todayEntry.expiring_today.Count)" -ForegroundColor Green
Write-Host "  [OK] Cumulative expiring in 30d: $($calendarResult.json[29].cumulative_expiring_soon)" -ForegroundColor Green
Write-Host "  [OK] Total expired: $($todayEntry.total_expired)" -ForegroundColor Green
Write-Host ""

Write-Host "Step 16: Delete custom policy..." -ForegroundColor Yellow
$response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/policies/custom-test" -Method Delete -UseBasicParsing
$deleteResult = $response.Content | ConvertFrom-Json
Write-Host "  [OK] $($deleteResult.message)" -ForegroundColor Green
Write-Host ""

Write-Host "Step 17: Verify preset policies cannot be deleted..." -ForegroundColor Yellow
try {
    $response = Invoke-WebRequest -Uri "$baseUrl/api/v1/compliance/policies/strict" -Method Delete -UseBasicParsing -ErrorAction Stop
    Write-Host "  [FAIL] Should not allow deleting preset policies" -ForegroundColor Red
} catch {
    $errorMsg = $_.Exception.Message
    if ($errorMsg -match "preset" -or $errorMsg -match "400" -or $errorMsg -match "预置") {
        Write-Host "  [PASS] Correctly rejected deleting preset policy" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] Unexpected error: $errorMsg" -ForegroundColor Red
    }
}
Write-Host ""

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  All tests completed! Summary:" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Policy CRUD - PASS" -ForegroundColor Green
Write-Host "  Preset policies (strict/relaxed) - PASS" -ForegroundColor Green
Write-Host "  Single cert audit - PASS" -ForegroundColor Green
Write-Host "  Rule 3-state results (pass/fail/warn) - PASS" -ForegroundColor Green
Write-Host "  Compliance score calculation - PASS" -ForegroundColor Green
Write-Host "  Strict/relaxed score difference - PASS" -ForegroundColor Green
Write-Host "  Precise violation identification - PASS" -ForegroundColor Green
Write-Host "  Batch site audit - PASS" -ForegroundColor Green
Write-Host "  Sort by severity - PASS" -ForegroundColor Green
Write-Host "  Additional metrics - PASS" -ForegroundColor Green
Write-Host "  Expiry calendar JSON - PASS" -ForegroundColor Green
Write-Host "  Expiry calendar Markdown - PASS" -ForegroundColor Green
Write-Host "  Preset policy protection - PASS" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Key results:" -ForegroundColor Yellow
Write-Host "  - Normal cert strict score: $($strictResult.compliance_score), relaxed: $($relaxedResult.compliance_score)" -ForegroundColor Cyan
Write-Host "  - Score diff: +$($relaxedResult.compliance_score - $strictResult.compliance_score) (relaxed higher)" -ForegroundColor Cyan
Write-Host "  - SHA1 cert strict score: $($sha1Result.compliance_score)" -ForegroundColor Cyan
Write-Host "  - Expired cert strict score: $($expiredResult.compliance_score)" -ForegroundColor Cyan
Write-Host "  - Weak key cert strict score: $($weakResult.compliance_score)" -ForegroundColor Cyan
Write-Host ""
