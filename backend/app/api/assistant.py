import re
import unicodedata
from typing import Annotated, Literal, Protocol
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from cyberrisk_engine.audit import audit
from cyberrisk_engine.policy import ORIGINAL, ROBUST, Policy, exact

from .inventory import latest_signals
from ..models.operations import AlertRow, Asset, Ticket, Vulnerability
from ..models.policy import Assessment, Conversation, Message, PolicyVersion
from ..security.auth import DB, Actor, permit
from ..services.records import event, page, record

router = APIRouter(prefix="/assistant", tags=["assistant"])
Use = Annotated[Actor, permit("assistant:use")]
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,14}\b", re.I)
UUID_PATTERN = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    message: str = Field(min_length=1, max_length=1800)
    language: Literal["es", "en"] = "es"
    conversation_id: UUID | None = None


def normalize(message):
    return "".join(ch for ch in unicodedata.normalize("NFKD", message.lower())
                   if not unicodedata.combining(ch))


class AssistantProvider(Protocol):
    def answer(self, db, actor, data: ChatRequest) -> str: ...


class DeterministicAssistant:
    def answer(self, db, actor, data):
        msg = normalize(data.message)

        def tr(es, en):
            return es if data.language == "es" else en

        if any(word in msg for word in ("exploit code", "codigo de exploit", "intrusion", "payload")):
            return tr("Puedo consultar señales defensivas, evidencias e historial de remediación.",
                      "I can review defensive signals, evidence and remediation history.")
        ref = UUID_PATTERN.search(msg)
        if ref and "operations:read" in actor.permissions:
            item = db.get(Assessment, UUID(ref.group()))
            if item:
                result = item.result
                score = " – ".join(result["score"]) if result["score"] else "—"
                return tr(f"Evaluación {item.id}\nÍndice: {score}\nCategorías: {', '.join(result['possible_priorities']) or '—'}\nAlerta: {item.alert}",
                          f"Assessment {item.id}\nScore: {score}\nCategories: {', '.join(result['possible_priorities']) or '—'}\nAlert: {item.alert}")
        identifier = CVE.search(msg)
        if identifier and "inventory:read" in actor.permissions:
            cve = identifier.group().upper()
            vuln = db.scalar(select(Vulnerability).where(
                Vulnerability.cve_id == cve, Vulnerability.synthetic.is_(False)))
            if not vuln:
                return tr(f"{cve} no está registrado en el catálogo operativo.",
                          f"{cve} is absent from the operational catalog.")
            signals = latest_signals(db, vuln.id)
            info = [cve]
            for name in ("CVSS", "EPSS", "KEV"):
                signal = signals.get(name)
                suffix = tr("desconocida", "unknown") if signal is None else (
                    f"{signal['value']} ({signal['source']} · {signal['observed_at'] or signal['created_at'][:10]})")
                info.append(name + ": " + suffix)
            return "\n".join(info)
        if ("ticket" in msg or "alerta" in msg or "alert" in msg) and "operation" in msg and "operations:read" in actor.permissions:
            tickets = db.scalar(select(func.count(Ticket.id)).where(Ticket.status != "RESOLVED"))
            pending = db.scalar(select(func.count(AlertRow.id)).where(AlertRow.status == "PENDING",
                                                                      AlertRow.kind == "CONFIRMED"))
            return tr(f"Operaciones: {tickets} tickets abiertos y {pending} alertas confirmadas pendientes.",
                      f"Operations: {tickets} open tickets and {pending} pending confirmed alerts.")
        if ("activos" in msg or "assets" in msg) and "inventory:read" in actor.permissions:
            count = db.scalar(select(func.count(Asset.id)).where(Asset.archived.is_(False)))
            return tr(f"Hay {count} activos vigentes en el inventario.", f"There are {count} active inventory records.")
        if any(word in msg for word in ("robust", "sintesis", "synthesis", "umbral", "threshold", "proposici", "proposition", "auditoria", "audit")):
            if "original" in msg:
                policy, label = ORIGINAL, tr("original", "original")
            elif "active" in msg or "activa" in msg:
                item = db.scalar(select(PolicyVersion).where(PolicyVersion.state == "ACTIVE"))
                if not item:
                    return tr("Todavía no hay una política activa.", "There is no active policy yet.")
                policy, label = Policy.from_mapping(item.config), f"v{item.number}"
            else:
                policy, label = ROBUST, tr("robusta", "robust")
            result = exact(audit(policy))
            reach, consistency, robust = result["reachability"], result["consistency"], result["robustness"]
            lines = [
                tr(f"Política {label}. Umbral Alta: {exact(policy.high)}.",
                   f"{label.capitalize()} policy. High threshold: {exact(policy.high)}."),
                tr("Categorías alcanzables: ", "Reachable categories: ") + ", ".join(reach["reachable"]),
                tr("Supremo sin alerta: ", "No-alert supremum: ") + consistency["upper_supremum_raw"],
            ]
            if robust.get("positive_interval"):
                b = robust["positive_interval"]
                interval = ("[" if b["lower_closed"] else "(") + b["lower"] + "; " + b["upper"] + ")"
                lines.append(tr("Intervalo con cobertura positiva: ", "Positive-coverage interval: ") + interval)
                if robust["optimal_threshold"]:
                    lines.append(tr("Máxima holgura en t = ", "Maximum slack at t = ") + robust["optimal_threshold"] + ".")
            return "\n".join(lines)
        if any(word in msg for word in ("epss", "cvss", "kev", "incertidumbre", "missing", "uncertainty", "score", "puntuacion")):
            return tr("CVSS mide severidad técnica. EPSS estima la probabilidad de explotación de un CVE en los próximos 30 días. KEV documenta explotación conocida. La criticidad aporta contexto del activo. Si faltan EPSS o CVSS, el motor evalúa el intervalo de valores posibles. R es un índice ordinal.\n\n$R = \\min(100, 50K + 25E + 1.5V + 2C)$",
                      "CVSS describes technical severity. EPSS estimates a CVE's exploitation probability over the next 30 days. KEV records known exploitation. Criticality represents asset context. If EPSS or CVSS is missing, the engine evaluates the full range of possible values. R is an ordinal index.\n\n$R = \\min(100, 50K + 25E + 1.5V + 2C)$")
        return tr("Puedo consultar un CVE registrado, una evaluación por UUID, los activos, o explicar la auditoría de la política original o robusta.",
                  "I can look up a registered CVE, an assessment UUID or the asset inventory, or explain the original and robust policy audits.")


provider: AssistantProvider = DeterministicAssistant()


def _owned(db, actor, key, lock=False):
    query = select(Conversation).where(Conversation.id == key, Conversation.user_id == actor.id)
    row = db.scalar(query.with_for_update() if lock else query)
    if row is None:
        raise HTTPException(404, "CONVERSATION_NOT_FOUND")
    return row


@router.get("/conversations")
def conversations(db: DB, actor: Use, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    query = select(Conversation).where(Conversation.user_id == actor.id).order_by(
        Conversation.created_at.desc(), Conversation.id)
    return page(db, query, offset, limit)


@router.get("/conversations/{key}")
def conversation(key: UUID, db: DB, actor: Use):
    row = _owned(db, actor, key)
    messages = db.scalars(select(Message).where(Message.conversation_id == row.id).order_by(Message.position))
    return {**record(row), "messages": [record(item) for item in messages]}


@router.post("/chat", status_code=201)
def chat(data: ChatRequest, request: Request, db: DB, actor: Use):
    if data.conversation_id:
        row = _owned(db, actor, data.conversation_id, lock=True)
    else:
        row = Conversation(user_id=actor.id, title=" ".join(data.message.split())[:140])
        db.add(row)
        db.flush()
    position = db.scalar(select(func.max(Message.position)).where(Message.conversation_id == row.id)) or 0
    if position >= 200:
        raise HTTPException(409, "CONVERSATION_LIMIT_REACHED")
    answer = provider.answer(db, actor, data)
    user_message = Message(conversation_id=row.id, position=position + 1, role="user", body=data.message)
    response = Message(conversation_id=row.id, position=position + 2, role="assistant", body=answer)
    db.add_all([user_message, response])
    db.flush()
    event(db, request, actor.id, "ASSISTANT_USED", "assistant", row,
          details={"position": response.position, "provider": "deterministic", "language": data.language})
    db.commit()
    return {"conversation_id": row.id, "messages": [record(user_message), record(response)]}
