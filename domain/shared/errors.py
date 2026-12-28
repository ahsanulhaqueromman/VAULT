"""Errors the domain and the use cases raise. They know nothing about HTTP: the presentation layer
(core.api) maps each kind to a status code, so the same rule answers the same way everywhere."""


class DomainError(Exception):
    """A rule was broken; `message` is safe to show to the person. `field` (optional) names the form
    field the message is about, so the page can show it under that field."""
    status = 400

    def __init__(self, message, field=None):
        super().__init__(message)
        self.message = message
        self.field = field


class ValidationError(DomainError):
    status = 400


class PermissionDenied(DomainError):
    status = 403


class NotFound(DomainError):
    status = 404


class Conflict(DomainError):
    status = 409


class TooManyAttempts(DomainError):
    status = 429


class OperationFailed(DomainError):
    """Something outside the rules failed (a saved password could not be decrypted, for example)."""
    status = 500


class Unavailable(OperationFailed):
    """A system VAULT depends on (a database, a server) cannot be reached right now; `message` says which."""
    status = 503
