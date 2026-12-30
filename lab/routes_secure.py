"""Hardened routes for the local lab (secure mode)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.responses import HTMLResponse

from lab.security import USERS_BY_ID, get_request_user, public_user

router = APIRouter()


@router.get("/search")
def search(request: Request, q: str = "") -> HTMLResponse:
    """Reflect the query through autoescaping (XSS is neutralized)."""
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "search.html",
        {"query": q, "mode": "secure"},
    )


@router.get("/account/{account_id}")
def account(
    request: Request,
    account_id: int,
    user: dict = Depends(get_request_user),
) -> HTMLResponse:
    """Require a valid key and ownership; return 404 for other accounts."""
    target = USERS_BY_ID.get(account_id)
    if target is None or target["id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Account not found")
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "account.html",
        {"user": public_user(target), "mode": "secure"},
    )


@router.get("/admin")
def admin(request: Request, user: dict = Depends(get_request_user)) -> HTMLResponse:
    """Require an authenticated administrator."""
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "admin.html",
        {"mode": "secure", "users": [public_user(item) for item in USERS_BY_ID.values()]},
    )
