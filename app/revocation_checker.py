from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from datetime import datetime, timezone, timedelta
from typing import Dict, Optional, List, Any, Tuple
from dataclasses import dataclass

from .models import (
    RevocationStatus,
    RevocationCheckResult,
)


@dataclass
class MockCRLEntry:
    serial_number: int
    revocation_date: datetime
    reason: str = "key_compromise"


@dataclass
class MockCRL:
    issuer: str
    issuer_cn: str
    entries: Dict[int, MockCRLEntry]
    last_update: datetime
    next_update: datetime
    crl_number: int


@dataclass
class MockOCSPResponse:
    serial_number: int
    status: RevocationStatus
    revocation_date: Optional[datetime]
    revocation_reason: Optional[str]
    produced_at: datetime
    this_update: datetime
    next_update: datetime
    responder_id: str


mock_crl_db: Dict[str, MockCRL] = {}
mock_ocsp_db: Dict[str, MockOCSPResponse] = {}
mock_crl_by_issuer: Dict[str, MockCRL] = {}


def init_mock_revocation_data():
    global mock_crl_db, mock_ocsp_db, mock_crl_by_issuer
    mock_crl_db.clear()
    mock_ocsp_db.clear()
    mock_crl_by_issuer.clear()

    now = datetime.now(timezone.utc)

    root_crl = MockCRL(
        issuer="CN=Test Root CA, O=Test Org, C=CN",
        issuer_cn="Test Root CA",
        entries={},
        last_update=now - timedelta(days=1),
        next_update=now + timedelta(days=30),
        crl_number=1001
    )
    mock_crl_db["http://crl.test-root.example.com/root.crl"] = root_crl
    mock_crl_by_issuer["CN=Test Root CA, O=Test Org, C=CN"] = root_crl

    intermediate_crl = MockCRL(
        issuer="CN=Test Intermediate CA, O=Test Org, C=CN",
        issuer_cn="Test Intermediate CA",
        entries={},
        last_update=now - timedelta(days=1),
        next_update=now + timedelta(days=30),
        crl_number=2001
    )
    mock_crl_db["http://crl.test-intermediate.example.com/intermediate.crl"] = intermediate_crl
    mock_crl_by_issuer["CN=Test Intermediate CA, O=Test Org, C=CN"] = intermediate_crl

    revoked_serial_1 = 12345678901234567890123456789012345678
    revoked_entry_1 = MockCRLEntry(
        serial_number=revoked_serial_1,
        revocation_date=now - timedelta(days=7),
        reason="key_compromise"
    )
    intermediate_crl.entries[revoked_serial_1] = revoked_entry_1
    mock_ocsp_db[str(revoked_serial_1)] = MockOCSPResponse(
        serial_number=revoked_serial_1,
        status=RevocationStatus.REVOKED,
        revocation_date=now - timedelta(days=7),
        revocation_reason="key_compromise",
        produced_at=now,
        this_update=now,
        next_update=now + timedelta(days=7),
        responder_id="CN=Test OCSP Responder, O=Test Org, C=CN"
    )

    revoked_serial_2 = 98765432109876543210987654321098765432
    revoked_entry_2 = MockCRLEntry(
        serial_number=revoked_serial_2,
        revocation_date=now - timedelta(days=30),
        reason="cessation_of_operation"
    )
    intermediate_crl.entries[revoked_serial_2] = revoked_entry_2
    mock_ocsp_db[str(revoked_serial_2)] = MockOCSPResponse(
        serial_number=revoked_serial_2,
        status=RevocationStatus.REVOKED,
        revocation_date=now - timedelta(days=30),
        revocation_reason="cessation_of_operation",
        produced_at=now,
        this_update=now,
        next_update=now + timedelta(days=7),
        responder_id="CN=Test OCSP Responder, O=Test Org, C=CN"
    )

    good_serial = 11111111111111111111111111111111111111
    mock_ocsp_db[str(good_serial)] = MockOCSPResponse(
        serial_number=good_serial,
        status=RevocationStatus.GOOD,
        revocation_date=None,
        revocation_reason=None,
        produced_at=now,
        this_update=now,
        next_update=now + timedelta(days=7),
        responder_id="CN=Test OCSP Responder, O=Test Org, C=CN"
    )


def _issuer_to_string(issuer: x509.Name) -> str:
    from .cert_parser import name_to_string
    return name_to_string(issuer)


def check_crl(
    cert: x509.Certificate,
    crl_urls: Optional[List[str]] = None
) -> Tuple[RevocationStatus, Optional[Dict[str, Any]]]:
    serial = cert.serial_number
    issuer_str = _issuer_to_string(cert.issuer)

    crl = None
    crl_url_used = None

    if crl_urls:
        for url in crl_urls:
            if url in mock_crl_db:
                crl = mock_crl_db[url]
                crl_url_used = url
                break

    if crl is None and issuer_str in mock_crl_by_issuer:
        crl = mock_crl_by_issuer[issuer_str]
        crl_url_used = "issuer_matched"

    if crl is None:
        return RevocationStatus.UNKNOWN, None

    now = datetime.now(timezone.utc)
    if now > crl.next_update:
        return RevocationStatus.UNKNOWN, {
            "error": "CRL has expired",
            "crl_issuer": crl.issuer,
            "crl_next_update": crl.next_update.isoformat(),
            "crl_url": crl_url_used
        }

    raw_entry = None
    if serial in crl.entries:
        entry = crl.entries[serial]
        raw_entry = {
            "serial_number": str(serial),
            "revocation_date": entry.revocation_date.isoformat(),
            "reason": entry.reason
        }
        return RevocationStatus.REVOKED, {
            "crl_issuer": crl.issuer,
            "crl_url": crl_url_used,
            "crl_last_update": crl.last_update.isoformat(),
            "crl_next_update": crl.next_update.isoformat(),
            "crl_number": crl.crl_number,
            "entry": raw_entry
        }

    return RevocationStatus.GOOD, {
        "crl_issuer": crl.issuer,
        "crl_url": crl_url_used,
        "crl_last_update": crl.last_update.isoformat(),
        "crl_next_update": crl.next_update.isoformat(),
        "crl_number": crl.crl_number,
        "total_revoked_entries": len(crl.entries)
    }


def check_ocsp(
    cert: x509.Certificate,
    ocsp_urls: Optional[List[str]] = None
) -> Tuple[RevocationStatus, Optional[Dict[str, Any]]]:
    serial = cert.serial_number
    serial_str = str(serial)

    if serial_str in mock_ocsp_db:
        response = mock_ocsp_db[serial_str]

        now = datetime.now(timezone.utc)
        if now > response.next_update:
            return RevocationStatus.UNKNOWN, {
                "error": "OCSP response has expired",
                "responder_id": response.responder_id,
                "next_update": response.next_update.isoformat()
            }

        raw_response = {
            "serial_number": str(response.serial_number),
            "status": response.status.value,
            "revocation_date": response.revocation_date.isoformat() if response.revocation_date else None,
            "revocation_reason": response.revocation_reason,
            "produced_at": response.produced_at.isoformat(),
            "this_update": response.this_update.isoformat(),
            "next_update": response.next_update.isoformat(),
            "responder_id": response.responder_id,
            "ocsp_url": ocsp_urls[0] if ocsp_urls else "mock"
        }

        return response.status, raw_response

    return RevocationStatus.UNKNOWN, {
        "error": "No OCSP response found for this certificate",
        "serial_number": serial_str
    }


def check_revocation(
    cert: x509.Certificate,
    crl_urls: Optional[List[str]] = None,
    ocsp_urls: Optional[List[str]] = None,
    prefer_ocsp: bool = True
) -> RevocationCheckResult:
    if prefer_ocsp and ocsp_urls:
        status, ocsp_raw = check_ocsp(cert, ocsp_urls)
        if status != RevocationStatus.UNKNOWN:
            revoked_at = None
            reason = None
            if ocsp_raw and status == RevocationStatus.REVOKED:
                if ocsp_raw.get("revocation_date"):
                    revoked_at = datetime.fromisoformat(ocsp_raw["revocation_date"])
                reason = ocsp_raw.get("revocation_reason")

            return RevocationCheckResult(
                status=status,
                revoked_at=revoked_at,
                reason=reason,
                check_method="OCSP",
                raw_ocsp_response=ocsp_raw
            )

    status, crl_raw = check_crl(cert, crl_urls)

    if status == RevocationStatus.UNKNOWN and ocsp_urls:
        status, ocsp_raw = check_ocsp(cert, ocsp_urls)
        if status != RevocationStatus.UNKNOWN:
            revoked_at = None
            reason = None
            if ocsp_raw and status == RevocationStatus.REVOKED:
                if ocsp_raw.get("revocation_date"):
                    revoked_at = datetime.fromisoformat(ocsp_raw["revocation_date"])
                reason = ocsp_raw.get("revocation_reason")

            return RevocationCheckResult(
                status=status,
                revoked_at=revoked_at,
                reason=reason,
                check_method="OCSP",
                raw_ocsp_response=ocsp_raw
            )

    revoked_at = None
    reason = None
    if crl_raw and status == RevocationStatus.REVOKED:
        entry = crl_raw.get("entry", {})
        if entry.get("revocation_date"):
            revoked_at = datetime.fromisoformat(entry["revocation_date"])
        reason = entry.get("reason")

    return RevocationCheckResult(
        status=status,
        revoked_at=revoked_at,
        reason=reason,
        check_method="CRL" if status != RevocationStatus.UNKNOWN else None,
        raw_crl_entry=crl_raw
    )


def add_revoked_certificate(
    issuer_cn: str,
    serial_number: int,
    revocation_reason: str = "key_compromise",
    revocation_date: Optional[datetime] = None
):
    if revocation_date is None:
        revocation_date = datetime.now(timezone.utc)

    for issuer_str, crl in mock_crl_by_issuer.items():
        if issuer_cn in issuer_str:
            crl.entries[serial_number] = MockCRLEntry(
                serial_number=serial_number,
                revocation_date=revocation_date,
                reason=revocation_reason
            )

            now = datetime.now(timezone.utc)
            mock_ocsp_db[str(serial_number)] = MockOCSPResponse(
                serial_number=serial_number,
                status=RevocationStatus.REVOKED,
                revocation_date=revocation_date,
                revocation_reason=revocation_reason,
                produced_at=now,
                this_update=now,
                next_update=now + timedelta(days=7),
                responder_id="CN=Test OCSP Responder, O=Test Org, C=CN"
            )
            return True

    return False


init_mock_revocation_data()
