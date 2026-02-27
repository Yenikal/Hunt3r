"""Aggregate all API v1 routers."""
from fastapi import APIRouter

from app.api.v1.endpoints import assets, projects, scans, system, templates, vulnerabilities, web_findings

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(system.router)
api_router.include_router(projects.router)
api_router.include_router(scans.router)
api_router.include_router(assets.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(templates.router)
api_router.include_router(web_findings.router)
