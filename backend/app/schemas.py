from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AlertIngest(BaseModel):
    detected_at: datetime | None = None
    source_ip: str
    destination_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    attack_type: str
    severity: Literal["warning", "alert", "block"]
    attack_probability: float | None = Field(default=None, ge=0, le=1)
    confidence: float | None = Field(default=None, ge=0, le=1)
    decision_threshold: float | None = Field(default=None, ge=0, le=1)
    action: str | None = None
    model_version: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class AlertRead(ORMModel):
    id: str
    detected_at: datetime
    source_ip: str
    destination_ip: str | None
    destination_port: int | None
    protocol: str | None
    attack_type: str
    severity: str
    status: str
    attack_probability: float | None
    confidence: float | None
    decision_threshold: float | None
    action: str | None
    model_version: str | None
    evidence: dict[str, Any]


class StatusUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"]


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


class NoteRead(ORMModel):
    id: int
    author: str
    body: str
    created_at: datetime


class EventRead(ORMModel):
    id: int
    actor: str
    event_type: str
    from_status: str | None
    to_status: str | None
    details: dict[str, Any]
    created_at: datetime


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=1024)


class TokenRead(BaseModel):
    access_token: str
    token_type: str = "bearer"
