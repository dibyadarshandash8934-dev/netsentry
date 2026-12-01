import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from redis import Redis
from redis.asyncio import Redis as AsyncRedis
from redis.exceptions import RedisError

from .database import SessionLocal, get_db
from .models import Alert, AlertEvent, AlertNote, User
from .schemas import AlertIngest, AlertRead, EventRead, LoginRequest, NoteCreate, NoteRead, StatusUpdate, TokenRead
from .security import CurrentUser, create_access_token, decode_username, verify_password

API_KEY = os.getenv("NETSENTRY_API_KEY", "local-development-key")
REDIS_URL = os.getenv("REDIS_URL")
ALERT_CHANNEL = "netsentry:alerts"
logger = logging.getLogger("netsentry.events")
redis_publisher = Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=0.5, socket_timeout=0.5) if REDIS_URL else None
VALID_TRANSITIONS = {
    "open": {"investigating", "resolved", "false_positive"},
    "investigating": {"open", "resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}

app = FastAPI(title="NetSentry API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["X-API-Key", "Authorization", "Content-Type"],
)


def authorize(x_api_key: Annotated[str | None, Header()] = None):
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


DB = Annotated[Session, Depends(get_db)]


def get_alert(db: Session, alert_id: str) -> Alert:
    row = db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return row


def publish_event(event: dict):
    """Publish after the database commit; Redis failure never rolls back an alert."""
    if redis_publisher is None:
        return
    try:
        redis_publisher.publish(ALERT_CHANNEL, json.dumps(event, default=str))
    except RedisError as exc:
        logger.warning("Could not publish alert update to Redis: %s", exc)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/ingest/alerts", response_model=AlertRead, status_code=status.HTTP_201_CREATED, dependencies=[Depends(authorize)])
def ingest_alert(payload: AlertIngest, db: DB):
    data = payload.model_dump()
    if data["detected_at"] is None:
        data["detected_at"] = datetime.now(timezone.utc)
    row = Alert(**data, status="open")
    db.add(row)
    db.flush()
    db.add(AlertEvent(alert_id=row.id, actor="detector", event_type="created", to_status="open", details={"source": "ingest"}))
    db.commit()
    db.refresh(row)
    publish_event({"type": "alert.created", "alert": AlertRead.model_validate(row).model_dump(mode="json")})
    return row


@app.websocket("/ws/alerts")
async def alerts_stream(websocket: WebSocket):
    await websocket.accept()
    try:
        credentials = await asyncio.wait_for(websocket.receive_json(), timeout=5)
        if not isinstance(credentials, dict):
            raise ValueError("Expected authentication object")
        username = decode_username(credentials.get("access_token", ""))
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.username == username))
            if user is None or not user.is_active:
                raise ValueError("Inactive account")
    except (asyncio.TimeoutError, ValueError, TypeError):
        await websocket.close(code=4401, reason="Invalid or expired access token")
        return
    if not REDIS_URL:
        await websocket.close(code=1013, reason="Live event service is not configured")
        return

    redis = AsyncRedis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=2, socket_timeout=15)
    try:
        async with redis.pubsub() as pubsub:
            await pubsub.subscribe(ALERT_CHANNEL)
            await websocket.send_json({"type": "connected"})
            while True:
                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=10)
                if message and message.get("data"):
                    await websocket.send_text(message["data"])
                else:
                    await websocket.send_json({"type": "heartbeat"})
    except (WebSocketDisconnect, RedisError):
        pass
    finally:
        await redis.aclose()


@app.post("/api/v1/auth/login", response_model=TokenRead)
def login(payload: LoginRequest, db: DB):
    user = db.scalar(select(User).where(User.username == payload.username))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password", headers={"WWW-Authenticate": "Bearer"})
    return TokenRead(access_token=create_access_token(user.username))


@app.get("/api/v1/alerts", response_model=list[AlertRead])
def list_alerts(
    db: DB,
    current_user: CurrentUser,
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    attack_type: str | None = None,
    source_ip: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    query = select(Alert)
    if status_filter:
        query = query.where(Alert.status == status_filter)
    if severity:
        query = query.where(Alert.severity == severity)
    if attack_type:
        query = query.where(Alert.attack_type == attack_type)
    if source_ip:
        query = query.where(Alert.source_ip == source_ip)
    if start:
        query = query.where(Alert.detected_at >= start)
    if end:
        query = query.where(Alert.detected_at <= end)
    return db.scalars(query.order_by(Alert.detected_at.desc()).limit(limit).offset(offset)).all()


@app.get("/api/v1/alerts/{alert_id}", response_model=AlertRead)
def alert_detail(alert_id: str, db: DB, current_user: CurrentUser):
    return get_alert(db, alert_id)


@app.patch("/api/v1/alerts/{alert_id}/status", response_model=AlertRead)
def update_status(alert_id: str, payload: StatusUpdate, db: DB, current_user: CurrentUser):
    row = get_alert(db, alert_id)
    if payload.status == row.status:
        return row
    if payload.status not in VALID_TRANSITIONS[row.status]:
        raise HTTPException(status_code=409, detail=f"Cannot change status from {row.status} to {payload.status}")
    previous = row.status
    row.status = payload.status
    db.add(AlertEvent(alert_id=row.id, actor=current_user.username, event_type="status_changed", from_status=previous, to_status=row.status))
    db.commit()
    db.refresh(row)
    publish_event({"type": "alert.status_changed", "alert_id": row.id, "status": row.status, "actor": current_user.username})
    return row


@app.post("/api/v1/alerts/{alert_id}/notes", response_model=NoteRead, status_code=201)
def add_note(alert_id: str, payload: NoteCreate, db: DB, current_user: CurrentUser):
    get_alert(db, alert_id)
    note = AlertNote(alert_id=alert_id, author=current_user.username, body=payload.body.strip())
    if not note.body:
        raise HTTPException(status_code=422, detail="Note cannot be blank")
    db.add(note)
    db.add(AlertEvent(alert_id=alert_id, actor=note.author, event_type="note_added", details={}))
    db.commit()
    db.refresh(note)
    publish_event({"type": "alert.note_added", "alert_id": alert_id, "actor": current_user.username})
    return note


@app.get("/api/v1/alerts/{alert_id}/activity")
def alert_activity(alert_id: str, db: DB, current_user: CurrentUser):
    get_alert(db, alert_id)
    events = db.scalars(select(AlertEvent).where(AlertEvent.alert_id == alert_id).order_by(AlertEvent.created_at)).all()
    notes = db.scalars(select(AlertNote).where(AlertNote.alert_id == alert_id).order_by(AlertNote.created_at)).all()
    return {"events": [EventRead.model_validate(e) for e in events], "notes": [NoteRead.model_validate(n) for n in notes]}


@app.get("/api/v1/alerts/{alert_id}/explanation")
def alert_explanation(alert_id: str, db: DB, current_user: CurrentUser):
    row = get_alert(db, alert_id)
    return {
        "alert_id": row.id,
        "attack_probability": row.attack_probability,
        "confidence": row.confidence,
        "decision_threshold": row.decision_threshold,
        "model_version": row.model_version,
        "evidence": row.evidence,
        "explanation_scope": row.evidence.get("explanation_scope", "recorded detector evidence; local feature attribution is not configured"),
    }


def alert_filters(db: Session, start: datetime | None, end: datetime | None):
    query = select(Alert)
    if start:
        query = query.where(Alert.detected_at >= start)
    if end:
        query = query.where(Alert.detected_at <= end)
    return query


@app.get("/api/v1/analytics/summary")
def analytics_summary(db: DB, current_user: CurrentUser, start: datetime | None = None, end: datetime | None = None):
    query = alert_filters(db, start, end).subquery()
    total = db.scalar(select(func.count()).select_from(query)) or 0
    severities = db.execute(select(query.c.severity, func.count()).group_by(query.c.severity)).all()
    statuses = db.execute(select(query.c.status, func.count()).group_by(query.c.status)).all()
    avg_probability = db.scalar(select(func.avg(query.c.attack_probability)))
    return {"total": total, "by_severity": dict(severities), "by_status": dict(statuses), "average_attack_probability": avg_probability}


@app.get("/api/v1/analytics/timeseries")
def analytics_timeseries(
    db: DB,
    current_user: CurrentUser,
    start: datetime | None = None,
    end: datetime | None = None,
    interval: str = Query(default="hour", pattern="^(minute|hour|day)$"),
):
    if db.get_bind().dialect.name == "postgresql":
        query = select(func.date_trunc(interval, Alert.detected_at).label("bucket"), func.count().label("count"))
        if start:
            query = query.where(Alert.detected_at >= start)
        if end:
            query = query.where(Alert.detected_at <= end)
        rows = db.execute(query.group_by("bucket").order_by("bucket")).all()
        return {"interval": interval, "points": [{"timestamp": bucket.isoformat(), "count": count} for bucket, count in rows]}

    # SQLite fallback keeps local testing and the quick-start path portable.
    rows = db.scalars(alert_filters(db, start, end).order_by(Alert.detected_at)).all()
    delta = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1)}[interval]
    buckets: dict[str, int] = {}
    for row in rows:
        ts = row.detected_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        seconds = int(delta.total_seconds())
        floored = datetime.fromtimestamp(int(ts.timestamp()) // seconds * seconds, timezone.utc)
        key = floored.isoformat()
        buckets[key] = buckets.get(key, 0) + 1
    return {"interval": interval, "points": [{"timestamp": key, "count": value} for key, value in sorted(buckets.items())]}


@app.get("/api/v1/analytics/breakdown")
def analytics_breakdown(db: DB, current_user: CurrentUser, group_by: str = Query(default="severity", pattern="^(severity|attack_type|status)$"), start: datetime | None = None, end: datetime | None = None):
    query = alert_filters(db, start, end).subquery()
    column = query.c[group_by]
    return {"group_by": group_by, "items": [{"key": key, "count": count} for key, count in db.execute(select(column, func.count()).group_by(column)).all()]}


@app.get("/api/v1/analytics/top-sources")
def analytics_top_sources(db: DB, current_user: CurrentUser, start: datetime | None = None, end: datetime | None = None, limit: int = Query(default=10, ge=1, le=100)):
    query = alert_filters(db, start, end).subquery()
    rows = db.execute(select(query.c.source_ip, func.count().label("count")).group_by(query.c.source_ip).order_by(func.count().desc()).limit(limit)).all()
    return {"items": [{"source_ip": ip, "count": count} for ip, count in rows]}


@app.get("/api/v1/analytics/model-performance")
def model_performance(current_user: CurrentUser):
    results_path = Path(__file__).resolve().parents[2] / "logs" / "evaluation_results.json"
    if not results_path.exists():
        return {"available": False, "models": []}
    import json
    return {"available": True, "models": json.loads(results_path.read_text())}
