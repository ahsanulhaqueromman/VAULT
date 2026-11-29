"""HTTP-shaped errors of the not-yet-migrated tiers; the presentation tier turns them into JSON answers.

New code raises domain.shared.errors (ValidationError, NotFound ...) instead; core.api maps both."""
from domain.shared.errors import DomainError


class ApiError(DomainError):
    """An error the browser should see as {"error": message} with an explicit HTTP status."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
