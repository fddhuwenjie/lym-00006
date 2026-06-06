$ErrorActionPreference = "Stop"

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  X.509 证书 API 服务启动脚本" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "正在检查 Node.js 环境..."
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    Write-Error "未找到 Node.js，请先安装 Node.js 16 或更高版本"
    exit 1
}
$nodeVersion = & node --version
$npmVersion = & npm --version
Write-Host "Node.js 版本: $nodeVersion" -ForegroundColor Green
Write-Host "npm 版本: $npmVersion" -ForegroundColor Green
Write-Host ""

Write-Host "正在检查 node_modules..."
if (-not (Test-Path "node_modules")) {
    Write-Host "正在安装依赖..."
    & npm install
    if ($LASTEXITCODE -ne 0) {
        Write-Error "依赖安装失败"
        exit 1
    }
    Write-Host "依赖安装成功" -ForegroundColor Green
} else {
    Write-Host "node_modules 已存在" -ForegroundColor Green
}
Write-Host ""

Write-Host "正在启动服务，监听端口 8006..." -ForegroundColor Yellow
Write-Host "服务启动后可以访问:"
Write-Host "  http://localhost:8006"
Write-Host "  http://localhost:8006/api/v1/health"
Write-Host "  http://localhost:8006/api/v1/test-certificates"
Write-Host ""
Write-Host "按 Ctrl+C 停止服务"
Write-Host ""

& node app/main.js
