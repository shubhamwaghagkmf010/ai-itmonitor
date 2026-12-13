"""Switches an administrator can flip at run time."""
from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.services.settings_store import get_setting


def ai_enabled_required(db: Session = Depends(get_db)) -> None:
    if not get_setting(db, "ai_enabled"):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="The AI assistant has been turned off by an administrator.")
