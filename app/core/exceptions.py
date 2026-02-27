"""Custom exception hierarchy for Hunt3r."""
from fastapi import HTTPException, status


class Hunt3rError(Exception):
    """Base error for all Hunt3r exceptions."""


class NotFoundError(Hunt3rError):
    def __init__(self, resource: str, id: int | str):
        self.resource = resource
        self.id = id
        super().__init__(f"{resource} with id={id} not found")


class ConflictError(Hunt3rError):
    def __init__(self, message: str):
        super().__init__(message)


class ValidationError(Hunt3rError):
    def __init__(self, message: str):
        super().__init__(message)


class ScanStateError(Hunt3rError):
    def __init__(self, scan_id: int, current_status: str, action: str):
        super().__init__(
            f"Cannot {action} scan {scan_id} in status '{current_status}'"
        )


class BinaryNotFoundError(Hunt3rError):
    def __init__(self, binary: str):
        super().__init__(f"Binary '{binary}' not found or not executable")


class ScopeViolationError(Hunt3rError):
    def __init__(self, target: str, project_id: int):
        super().__init__(
            f"Target '{target}' is outside the scope of project {project_id}"
        )


class DownloadError(Hunt3rError):
    def __init__(self, url: str, reason: str):
        super().__init__(f"Failed to download {url}: {reason}")


def not_found_exception(resource: str, id: int | str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"{resource} with id={id} not found",
    )


def conflict_exception(message: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=message,
    )


def bad_request_exception(message: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=message,
    )
