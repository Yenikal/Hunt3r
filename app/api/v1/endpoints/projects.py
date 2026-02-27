"""Project CRUD endpoints."""
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.dependencies import verify_api_key
from app.core.database import get_db
from app.core.exceptions import not_found_exception
from app.models import Project
from app.schemas.project import ProjectCreate, ProjectList, ProjectResponse, ProjectUpdate

router = APIRouter(prefix="/projects", tags=["Projects"], dependencies=[Depends(verify_api_key)])


@router.get("/", response_model=ProjectList)
async def list_projects(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    is_active: Optional[bool] = Query(None),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Project)
    if is_active is not None:
        stmt = stmt.where(Project.is_active == is_active)
    stmt = stmt.offset(skip).limit(limit)

    count_stmt = select(func.count(Project.id))
    if is_active is not None:
        count_stmt = count_stmt.where(Project.is_active == is_active)

    items = (await db.execute(stmt)).scalars().all()
    total = (await db.execute(count_stmt)).scalar_one()
    return ProjectList(items=list(items), total=total)


@router.post("/", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(payload: ProjectCreate, db: AsyncSession = Depends(get_db)):
    # Check uniqueness
    existing = (await db.execute(select(Project).where(Project.name == payload.name))).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Project '{payload.name}' already exists")

    project = Project(**payload.model_dump())
    db.add(project)
    await db.commit()
    await db.refresh(project)
    return project


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(project_id: int, db: AsyncSession = Depends(get_db)):
    project = (await db.execute(select(Project).where(Project.id == project_id))).scalar_one_or_none()
    if not project:
        raise not_found_exception("Project", project_id)
    return project


@router.put("/{project_id}", response_model=ProjectResponse)
async def update_project(
    project_id: int,
    payload: ProjectUpdate,
    db: AsyncSession = Depends(get_db),
):
    project = (await db.execute(select(Project).where(Project.id == project_id))).scalar_one_or_none()
    if not project:
        raise not_found_exception("Project", project_id)

    update_data = payload.model_dump(exclude_unset=True)
    for k, v in update_data.items():
        setattr(project, k, v)

    await db.commit()
    await db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(project_id: int, db: AsyncSession = Depends(get_db)):
    project = (await db.execute(select(Project).where(Project.id == project_id))).scalar_one_or_none()
    if not project:
        raise not_found_exception("Project", project_id)

    # Soft delete
    project.is_active = False
    await db.commit()
