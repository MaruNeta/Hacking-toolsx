"""FastAPI factory and loopback-safe server launcher for the educational lab."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from starlette.responses import HTMLResponse

from lab.routes_insecure import router as insecure_router
from lab.routes_secure import router as secure_router
from lab.security import validate_bind_target

TEMPLATES_DIR = Path(__file__).parent / "templates"
MODES = frozenset({"insecure", "secure"})


def create_app(mode: str = "insecure") -> FastAPI:
    """Create a lab app in insecure or secure mode."""
    if mode not in MODES:
        raise ValueError(f"Unknown lab mode: {mode!r}")

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app = FastAPI(
        title="SecOps-Toolkit AppSec Lab",
        description=(
            "Intentionally vulnerable and hardened demos for local learning. "
            "Bind to loopback unless you explicitly allow a non-local address."
        ),
        version="0.4.0",
    )
    app.state.mode = mode
    app.state.templates = templates
    app.include_router(insecure_router if mode == "insecure" else secure_router)

    @app.get("/")
    def index(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "index.html",
            {"mode": mode},
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": mode}

    return app


def run_lab(
    *,
    mode: str,
    host: str,
    port: int,
    allow_nonlocal: bool,
) -> None:
    """Validate the bind target, build the app, and block until interrupted."""
    validate_bind_target(host, allow_nonlocal)
    app = create_app(mode)

    import uvicorn

    if mode == "insecure":
        print(
            "WARNING: insecure mode contains intentionally vulnerable endpoints. "
            "Keep it on loopback or explicitly allow a non-local bind.",
            flush=True,
        )
    print(f"SecOps-Toolkit lab ({mode}) listening on http://{host}:{port}", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="info")
