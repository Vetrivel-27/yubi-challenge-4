"""Accept call audits and serve redacted records through FastAPI."""

import hmac
from dataclasses import asdict
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from adapters.service import MAX_BODY, ROOT, AuditService
from domain.models import Call, PublicId, StoredAudit
from ledger.store import ConflictingCall
from ui.render import audit_list, details, ledger_view, policy_view


def create_app(audit: AuditService, ingest_token: str | None = None) -> FastAPI:
    app = FastAPI(title="Call Ledger Audit API")
    app.mount("/assets", StaticFiles(directory=ROOT / "src" / "ui" / "static"), name="ui-assets")

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "invalid_request"}, status_code=422)

    @app.get("/", response_class=HTMLResponse)
    def console(
        verdict: Literal["", "pass", "warning", "critical"] = "",
        offset: Annotated[int, Query(ge=0)] = 0,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> str:
        counts, days, latency = audit.ledger.analytics()
        return audit_list(counts, days, latency, audit.ledger.rows(offset, limit, verdict or None), verdict or None, offset, limit)

    @app.get("/calls/{call_id}", response_class=HTMLResponse)
    def call_detail(call_id: PublicId) -> str:
        entry = audit.ledger.get(call_id)
        if not entry:
            raise HTTPException(404, "audit_not_found")
        return details(entry, audit.pipeline.pack.policy)

    @app.get("/policy", response_class=HTMLResponse)
    def inspect_policy() -> str:
        return policy_view(audit.pipeline.pack.policy)

    @app.get("/ledger", response_class=HTMLResponse)
    def inspect_ledger() -> str:
        return ledger_view(audit.ledger.verify())

    @app.get("/api/audits", response_model=list[StoredAudit])
    def list_audits(
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
        offset: Annotated[int, Query(ge=0)] = 0,
        verdict: Literal["pass", "warning", "critical"] | None = None,
    ) -> list[StoredAudit]:
        return audit.ledger.rows(offset, limit, verdict)

    @app.get("/api/audits/{call_id}", response_model=StoredAudit)
    def get_audit(call_id: PublicId) -> StoredAudit:
        entry = audit.ledger.get(call_id)
        if not entry:
            raise HTTPException(404, "audit_not_found")
        return entry

    @app.get("/api/ledger/verify")
    def verify_ledger() -> dict[str, object]:
        return asdict(audit.ledger.verify())

    @app.post("/api/audits", response_model=StoredAudit)
    async def ingest(request: Request) -> StoredAudit:
        if not ingest_token:
            raise HTTPException(503, "ingestion_disabled")
        provided = request.headers.get("Authorization", "")
        if not hmac.compare_digest(provided.encode(), f"Bearer {ingest_token}".encode()):
            raise HTTPException(401, "authentication_required")
        payload = bytearray()
        async for chunk in request.stream():
            if len(payload) + len(chunk) > MAX_BODY:
                raise HTTPException(413, "payload_too_large")
            payload.extend(chunk)
        try:
            call = Call.model_validate_json(payload)
        except (ValidationError, ValueError):
            raise HTTPException(422, "invalid_call") from None
        try:
            return await run_in_threadpool(audit.audit, call)
        except ConflictingCall:
            raise HTTPException(409, "conflicting_call") from None

    return app
