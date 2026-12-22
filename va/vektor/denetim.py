# -*- coding: utf-8 -*-
"""Denetim kaydı yardımcıları."""
from __future__ import annotations

from .db import AuditLog


def denetim_yaz(oturum, *, tenant_id=None, user_id=None, action: str, entity_type: str = "",
                entity_id: str = "", old=None, new=None, istek=None) -> AuditLog:
    ip = ""
    ua = ""
    if istek is not None:
        try:
            ip = istek.client.host if istek.client else ""
        except Exception:
            ip = ""
        ua = (istek.headers.get("user-agent") or "")[:300]
    kayit = AuditLog(
        tenant_id=tenant_id,
        user_id=user_id if isinstance(user_id, str) else (getattr(user_id, "id", None)),
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id or ""),
        old_value=old,
        new_value=new,
        ip_address=ip,
        user_agent=ua,
    )
    oturum.add(kayit)
    return kayit
