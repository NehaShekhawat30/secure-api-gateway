import logging

from rest_framework.views import exception_handler

logger = logging.getLogger("security")


def security_exception_handler(exc, context):
    """
    Wraps DRF's default exception handler. Unhandled (500-level) exceptions
    are logged server-side with full detail but returned to the client as a
    generic message — avoids leaking stack traces, DB errors, or internal
    paths (OWASP Top 10 A05: Security Misconfiguration).
    """
    response = exception_handler(exc, context)

    if response is None:
        request = context.get("request")
        logger.error(
            "Unhandled exception on %s: %s",
            getattr(request, "path", "unknown"),
            exc,
            exc_info=True,
        )
        from rest_framework.response import Response
        from rest_framework import status

        return Response(
            {"detail": "An unexpected error occurred."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    return response
