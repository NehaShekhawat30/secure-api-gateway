import logging

from .models import AuditLog

logger = logging.getLogger("security")


def log_event(request, event, user=None, username_attempted="", metadata=None):
    """
    Single entry point for writing an audit trail row. Also mirrors the
    event to the 'security' logger so it shows up in console/host logs in
    real time, in addition to being queryable in the DB.
    """
    ip_address = getattr(request, "client_ip", None)
    user_agent = request.META.get("HTTP_USER_AGENT", "")[:512]

    entry = AuditLog.objects.create(
        user=user,
        username_attempted=username_attempted or (user.username if user else ""),
        event=event,
        ip_address=ip_address,
        user_agent=user_agent,
        metadata=metadata or {},
    )
    logger.info("AUDIT %s user=%s ip=%s", event, entry.username_attempted, ip_address)
    return entry
