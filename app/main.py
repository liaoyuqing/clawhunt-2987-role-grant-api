"""ASGI entry point: uvicorn app.main:app"""

from __future__ import annotations

from fastapi import FastAPI

from app.errors import install_error_handlers
from app.routers import iam_roles


def create_app() -> FastAPI:
    app = FastAPI(
        title="Member-space IAM role grants",
        version="1.0.0",
        description="Grant, list and revoke employee roles per club, with expiry sweeping and audit events.",
    )
    install_error_handlers(app)
    app.include_router(iam_roles.router)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
