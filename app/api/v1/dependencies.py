"""FastAPI shared dependencies."""
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db

settings = get_settings()

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def verify_api_key(
    x_api_key: str = Security(api_key_header),
    db: AsyncSession = Depends(get_db),
) -> str:
    """Validate the X-API-Key header; checks DB override first, then .env fallback."""
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    # Import here to avoid circular imports
    from app.models.system_setting import SystemSetting
    row = await db.get(SystemSetting, "api_key_override")
    effective_key = (row.value if row and row.value else None) or settings.API_KEY
    if x_api_key != effective_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return x_api_key
