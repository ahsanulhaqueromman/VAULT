"""
The tiny API layer used by every JSON endpoint.

    @api(GET="viewer", POST="operator")
    def devices(request): ...

* only the listed HTTP methods are allowed (others get 405)
* the person must be signed in (401) and have at least the listed role (403)
* raise ApiError(400, "message") anywhere to answer with {"error": "message"}
* unexpected exceptions are logged and hidden from the browser (500)
"""
import logging
from functools import wraps

from django.http import Http404, JsonResponse

from core.exceptions import ApiError  # noqa: F401  (re-exported for views)
from domain.shared.actor import Actor
from domain.shared.errors import DomainError

logger = logging.getLogger("dbms")


def error_response(status, message, field=None):
    body = {"error": message}
    if field:
        body["field"] = field                # the form field the message is about
    return JsonResponse(body, status=status)


def actor_of(request):
    """The signed-in person as the domain sees them."""
    user = request.user
    return Actor(id=user.pk, username=user.username, is_admin=bool(user.has_role("admin")),
                 is_superuser=bool(user.is_superuser))


def api(**method_roles):
    allowed = {method.upper(): role for method, role in method_roles.items()}

    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            user = request.user
            if not user.is_authenticated or not user.is_active:
                return error_response(401, "Please sign in")
            if request.method not in allowed:
                response = error_response(405, "Method not allowed")
                response["Allow"] = ", ".join(allowed)
                return response
            if not user.has_role(allowed[request.method]):
                logger.warning("API access denied for user=%s path=%s method=%s",
                               getattr(user, "username", "-"), request.path, request.method)
                return error_response(403, "Your role does not allow this action")
            try:
                return view(request, *args, **kwargs)
            except DomainError as e:                 # ApiError is a DomainError with its own status
                return error_response(e.status, e.message, getattr(e, "field", None))
            except Http404:
                return error_response(404, "Not found")
            except Exception:
                logger.exception("Unhandled error on %s %s", request.method, request.path)
                return error_response(500, "Internal server error")
        return wrapper
    return decorator
