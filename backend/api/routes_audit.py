"""Security assurance API (the "Assurance" pages). Read-mostly; changes are recorded in the audit database.

Remediation (changing source code) is deliberately NOT available over the API:
it needs a source checkout and explicit approval flags on the command line.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ..audit import assurance, findings, monitor, remediation, runner
from ..audit.export import build_export, dumps
from ..audit.service import AuditBusy
from ..errors import AppError
from .context import Ctx, ok

router = APIRouter(prefix="/api/v1/audit", tags=["assurance"])
AuditId = Query(None, pattern=r"^A-\d{8}-[0-9a-f]{8}$")


class RunRequest(BaseModel):
    online: bool = False
    run_test_suite: bool = False
    external_tools: bool = True


class TriageRequest(BaseModel):
    status: Literal["false_positive", "accepted_risk", "open"]
    justification: str = Field("", max_length=4000)


class MonitorRequest(BaseModel):
    enabled: bool | None = None
    interval_hours: int | None = Field(None, ge=1, le=720)
    drift_minutes: int | None = Field(None, ge=1, le=1440)
    online: bool | None = None
    run_test_suite: bool | None = None


class ExternalRequest(BaseModel):
    assessor: str = Field(..., min_length=2, max_length=200)
    scope: str = Field(..., min_length=2, max_length=2000)
    date: str = Field(..., min_length=4, max_length=40)
    outcome: str = Field(..., min_length=2, max_length=2000)
    reference: str = Field("", max_length=400)


def _svc(ctx: Any) -> Any:
    try:
        return ctx.audit_service()
    except Exception as e:  # noqa: BLE001
        raise AppError(503, "audit_unavailable", f"The security auditor could not open its database ({type(e).__name__}).") from e


@router.get("/overview", summary="Assurance dashboard data (every value references an audit record)")
def overview(ctx: Ctx) -> dict[str, Any]:
    return ok(_svc(ctx).overview())


@router.post("/run", status_code=202, summary="Start an audit in the background")
def run(req: RunRequest, ctx: Ctx) -> dict[str, Any]:
    try:
        return ok(_svc(ctx).start_audit(online=req.online, run_test_suite=req.run_test_suite, external_tools=req.external_tools,
                                        trigger="manual", actor="local user"))
    except AuditBusy as e:
        raise AppError(409, "audit_running", str(e)) from e


@router.get("/progress", summary="Progress of the running audit")
def progress(ctx: Ctx) -> dict[str, Any]:
    return ok(_svc(ctx).progress)


@router.get("/checks", summary="Registered checks")
def checks(_ctx: Ctx) -> dict[str, Any]:
    return ok(runner.registry())


@router.get("/runs/{audit_id}", summary="One audit: options, every check result with evidence, and the outcome")
def run_detail(ctx: Ctx, audit_id: str) -> dict[str, Any]:
    a = _svc(ctx).audit(audit_id)
    if a is None:
        raise AppError(404, "not_found", "Unknown audit.")
    return ok(a)


@router.get("/findings", summary="Findings (unresolved first)")
def list_findings(ctx: Ctx, status: str | None = Query(None, max_length=30), severity: str | None = Query(None, max_length=20)) -> dict[str, Any]:
    rows = findings.listing(_svc(ctx).store, status=status, severity=severity)
    return ok([{k: v for k, v in f.items() if k != "history"} for f in rows])


@router.get("/findings/{finding_id}", summary="One finding with its full history")
def finding_detail(ctx: Ctx, finding_id: str) -> dict[str, Any]:
    f = findings.build_state(_svc(ctx).store).get(finding_id)
    if f is None:
        raise AppError(404, "not_found", "Unknown finding.")
    return ok(f)


@router.post("/findings/{finding_id}/triage", summary="Mark as false positive / accepted risk (justification required) or reopen")
def triage(ctx: Ctx, finding_id: str, req: TriageRequest) -> dict[str, Any]:
    try:
        return ok(findings.triage(_svc(ctx).store, finding_id, req.status, req.justification, "local user"))
    except findings.FindingError as e:
        raise AppError(400, "invalid_request", str(e)) from e


@router.get("/frameworks", summary="Framework control statuses from the latest audit")
def frameworks(ctx: Ctx) -> dict[str, Any]:
    latest = runner.latest(_svc(ctx).store)
    if not latest:
        return ok(None)
    return ok({"audit_id": latest["audit_id"], **latest["frameworks"]})


@router.get("/chain", summary="Verify the audit database hash chain and signatures")
def chain(ctx: Ctx) -> dict[str, Any]:
    return ok(_svc(ctx).store.verify_chain())


def _audit_or_latest(ctx: Any, audit_id: str | None) -> str:
    aid = audit_id or (runner.latest(_svc(ctx).store) or {}).get("audit_id")
    if not aid:
        raise AppError(404, "not_found", "No completed audit yet.")
    return str(aid)


@router.get("/export.json", summary="Signed JSON export of one audit")
def export_json(ctx: Ctx, audit_id: str | None = AuditId) -> Response:
    aid = _audit_or_latest(ctx, audit_id)
    try:
        body = dumps(build_export(_svc(ctx).store, aid))
    except ValueError as e:
        raise AppError(404, "not_found", str(e)) from e
    return Response(body, media_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="cipher-audit-{aid}.json"', "Cache-Control": "no-store"})


@router.get("/report.pdf", summary="PDF report of one audit")
def export_pdf(ctx: Ctx, audit_id: str | None = AuditId) -> Response:
    from ..audit.report_pdf import render
    aid = _audit_or_latest(ctx, audit_id)
    store = _svc(ctx).store
    try:
        body = render(build_export(store, aid), store.verify_chain())
    except ValueError as e:
        raise AppError(404, "not_found", str(e)) from e
    return Response(body, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="cipher-audit-{aid}.pdf"', "Cache-Control": "no-store"})


@router.get("/monitor", summary="Monitoring configuration, drift status and notifications")
def monitor_get(ctx: Ctx) -> dict[str, Any]:
    svc = _svc(ctx)
    return ok({"config": monitor.get_config(svc.store), "drift": svc.drift_check(),
               "notifications": monitor.notifications(svc.store, include_acknowledged=True, limit=100),
               "scheduler_error": svc.scheduler.last_error})


@router.put("/monitor", summary="Change monitoring configuration")
def monitor_put(ctx: Ctx, req: MonitorRequest) -> dict[str, Any]:
    patch = {k: v for k, v in req.model_dump().items() if v is not None}
    try:
        return ok(monitor.set_config(_svc(ctx).store, patch, "local user"))
    except ValueError as e:
        raise AppError(400, "invalid_request", str(e)) from e


@router.post("/notifications/{seq}/ack", summary="Acknowledge a notification (it stays in the history)")
def ack(ctx: Ctx, seq: int) -> dict[str, Any]:
    try:
        monitor.acknowledge(_svc(ctx).store, seq, "local user")
    except ValueError as e:
        raise AppError(404, "not_found", str(e)) from e
    return ok({"acknowledged": seq})


@router.get("/remediation", summary="Remediation proposals and outcomes (applying a change is CLI-only)")
def remediation_history(ctx: Ctx) -> dict[str, Any]:
    return ok(remediation.history(_svc(ctx).store))


@router.get("/external-assessments", summary="Recorded external assessments (not verified by CIPHER)")
def external_list(ctx: Ctx) -> dict[str, Any]:
    return ok(assurance.external_assessments(_svc(ctx).store))


@router.post("/external-assessments", summary="Record an external assessment (does not change the computed level)")
def external_add(ctx: Ctx, req: ExternalRequest) -> dict[str, Any]:
    assurance.record_external(_svc(ctx).store, assessor=req.assessor, scope=req.scope, date=req.date, reference=req.reference,
                              outcome=req.outcome, actor="local user")
    return ok(assurance.external_assessments(_svc(ctx).store))
