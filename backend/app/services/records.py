import csv
import io
import json

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response
from sqlalchemy import func, select

from ..core.db import utcnow
from ..models.identity import AuditLog


def record(row, exclude=()):
    return jsonable_encoder({column.key: getattr(row, column.key) for column in row.__table__.columns
                             if column.key not in exclude})


def event(db, request, actor, action, module, entity=None, *, outcome="SUCCESS",
          previous=None, current=None, details=None):
    row = AuditLog(actor_id=actor, action=action, module=module,
                   entity_type=entity.__tablename__ if entity is not None else None,
                   entity_id=str(entity.id) if entity is not None else None,
                   outcome=outcome, correlation_id=request.state.correlation,
                   previous=previous, current=current, details=details or {})
    db.add(row)


def required(db, model, key, *, lock=False):
    row = db.get(model, key, with_for_update=lock)
    if row is None:
        raise HTTPException(404, "RESOURCE_NOT_FOUND")
    return row


def page(db, query, offset, limit):
    count = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    return {"items": [record(row) for row in db.scalars(query.offset(offset).limit(limit))],
            "total": count, "offset": offset, "limit": limit}


def csv_download(rows, filename):
    items = list(rows)
    buffer = io.StringIO(newline="")
    if items:
        writer = csv.DictWriter(buffer, fieldnames=list(items[0]))
        writer.writeheader()
        for item in items:
            cells = {}
            for key, value in item.items():
                if isinstance(value, (dict, list)):
                    value = json.dumps(value, ensure_ascii=False)
                if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                    value = "'" + value
                cells[key] = value
            writer.writerow(cells)
    return Response(buffer.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def as_utc(value):
    return value if value.tzinfo else value.replace(tzinfo=utcnow().tzinfo)
