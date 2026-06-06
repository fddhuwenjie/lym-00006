from fastapi import FastAPI, HTTPException, Body, Query
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import base64
import binascii

from .models import (
    CertificateFormat,
    ParsedCertificate,
    ChainBuildRequest,
    ChainBuildResult,
    ChainVerificationResult,
    RevocationCheckResult,
    BatchAnalysisResult,
    TestCertificateInfo,
    TestCertificatesResponse,
)
from .cert_parser import (
    parse_certificate,
    load_certificate,
    _parse_crl_distribution_points,
    _parse_authority_info_access,
)
from .cert_chain_builder import build_certificate_chain
from .cert_chain_verifier import verify_certificate_chain
from .revocation_checker import check_revocation, init_mock_revocation_data
from .batch_analyzer import analyze_certificates, analyze_certificate
from .test_certificates import (
    get_test_certificates,
    get_test_certificate_by_id,
    generate_all_test_certificates,
)


app = FastAPI(
    title="X.509 证书解析与吊销验证 API",
    description="提供 X.509 证书解析、链构建、链验证、吊销检查、批量分析等功能",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup_event():
    init_mock_revocation_data()
    generate_all_test_certificates()


class ParseRequest(BaseModel):
    certificate: str = Field(..., description="PEM 或 DER 格式的证书数据")
    format: CertificateFormat = Field(CertificateFormat.PEM, description="证书格式")


@app.post(
    "/api/v1/certificate/parse",
    response_model=ParsedCertificate,
    summary="解析证书",
    description="解析 PEM 或 DER 格式的 X.509 证书，返回结构化字段"
)
async def parse_cert_endpoint(request: ParseRequest):
    try:
        parsed = parse_certificate(request.certificate, request.format)
        return parsed
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"证书解析失败: {str(e)}")


@app.post(
    "/api/v1/certificate/chain/build",
    response_model=ChainBuildResult,
    summary="构建证书链",
    description="根据传入的叶子证书和中间证书集合，自动按颁发关系拼装完整证书链"
)
async def build_chain_endpoint(request: ChainBuildRequest):
    try:
        result = build_certificate_chain(request)
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"证书链构建失败: {str(e)}")


@app.post(
    "/api/v1/certificate/chain/verify",
    response_model=ChainVerificationResult,
    summary="验证证书链",
    description="逐级校验签名、有效期、路径长度、名称约束、关键扩展是否被识别"
)
async def verify_chain_endpoint(request: ChainBuildRequest):
    try:
        result = verify_certificate_chain(request)
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"证书链验证失败: {str(e)}")


class RevocationCheckRequest(BaseModel):
    certificate: str = Field(..., description="PEM 或 DER 格式的证书数据")
    format: CertificateFormat = Field(CertificateFormat.PEM, description="证书格式")
    prefer_ocsp: bool = Field(True, description="是否优先使用 OCSP 检查")


@app.post(
    "/api/v1/certificate/revocation/check",
    response_model=RevocationCheckResult,
    summary="检查证书吊销状态",
    description="根据预置的 CRL 与 OCSP 响应模拟数据，判断证书是否被吊销"
)
async def check_revocation_endpoint(request: RevocationCheckRequest):
    try:
        cert = load_certificate(request.certificate, request.format)

        crl_urls = []
        ocsp_urls = []

        try:
            from cryptography import x509
            cdp_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.CRL_DISTRIBUTION_POINTS)
            cdps = _parse_crl_distribution_points(cdp_ext)
            for cdp in cdps:
                crl_urls.extend(cdp.urls)
        except Exception:
            pass

        try:
            from cryptography import x509
            aia_ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
            ocsp_urls = _parse_authority_info_access(aia_ext)
        except Exception:
            pass

        result = check_revocation(cert, crl_urls, ocsp_urls, request.prefer_ocsp)
        return result
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"吊销检查失败: {str(e)}")


class BatchAnalysisRequest(BaseModel):
    certificates: List[str] = Field(..., description="PEM 格式的证书数据列表")
    format: CertificateFormat = Field(CertificateFormat.PEM, description="证书格式")
    expiring_days_threshold: int = Field(30, description="即将过期的天数阈值")
    check_revocation_status: bool = Field(False, description="是否检查吊销状态")


@app.post(
    "/api/v1/certificates/batch/analyze",
    response_model=BatchAnalysisResult,
    summary="批量分析证书",
    description="批量评估证书的剩余有效天数、是否即将过期、密钥强度评级、签名算法是否过时，给出综合安全评分"
)
async def batch_analyze_endpoint(request: BatchAnalysisRequest):
    try:
        result = analyze_certificates(
            request.certificates,
            request.format,
            request.expiring_days_threshold,
            request.check_revocation_status
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"批量分析失败: {str(e)}")


@app.get(
    "/api/v1/test-certificates",
    response_model=TestCertificatesResponse,
    summary="获取所有测试证书",
    description="获取预置的测试证书集合，覆盖各种场景"
)
async def get_test_certs_endpoint():
    try:
        certs = get_test_certificates()
        return TestCertificatesResponse(
            count=len(certs),
            certificates=certs
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"获取测试证书失败: {str(e)}")


@app.get(
    "/api/v1/test-certificates/{cert_id}",
    response_model=TestCertificateInfo,
    summary="根据 ID 获取测试证书",
    description="根据指定的 ID 获取单个测试证书"
)
async def get_test_cert_by_id_endpoint(cert_id: str):
    try:
        cert = get_test_certificate_by_id(cert_id)
        if cert is None:
            raise HTTPException(status_code=404, detail=f"未找到 ID 为 {cert_id} 的测试证书")
        return cert
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"获取测试证书失败: {str(e)}")


@app.get(
    "/api/v1/health",
    summary="健康检查",
    description="检查服务是否正常运行"
)
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0"
    }


@app.get("/", include_in_schema=False)
async def root():
    return {
        "name": "X.509 证书解析与吊销验证 API",
        "version": "1.0.0",
        "endpoints": {
            "POST /api/v1/certificate/parse": "解析证书",
            "POST /api/v1/certificate/chain/build": "构建证书链",
            "POST /api/v1/certificate/chain/verify": "验证证书链",
            "POST /api/v1/certificate/revocation/check": "检查证书吊销状态",
            "POST /api/v1/certificates/batch/analyze": "批量分析证书",
            "GET /api/v1/test-certificates": "获取所有测试证书",
            "GET /api/v1/test-certificates/{cert_id}": "根据 ID 获取测试证书",
            "GET /api/v1/health": "健康检查",
            "GET /docs": "API 文档",
        }
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8006,
        reload=True
    )
