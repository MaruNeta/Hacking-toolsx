"""Deliberately vulnerable routes for the local lab (insecure mode only)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from starlette.responses import HTMLResponse

from lab.security import USERS_BY_ID, public_user

router = APIRouter()


@router.get("/search")
def search(request: Request, q: str = "") -> HTMLResponse:
    """Reflect the query without escaping (demonstrates reflected XSS)."""
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "search.html",
        {"query": q, "mode": "insecure"},
    )


@router.get("/account/{account_id}")
def account(request: Request, account_id: int) -> HTMLResponse:
    """Return any account without authentication (demonstrates IDOR)."""
    user = USERS_BY_ID.get(account_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Account not found")
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "account.html",
        {"user": public_user(user), "mode": "insecure"},
    )


@router.get("/admin")
def admin(request: Request) -> HTMLResponse:
    """Show the admin panel without any authorization check."""
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "admin.html",
        {"mode": "insecure", "users": [public_user(user) for user in USERS_BY_ID.values()]},
    )
