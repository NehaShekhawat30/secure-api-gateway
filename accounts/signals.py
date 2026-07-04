"""
The API login/logout flow logs directly via audit.utils.log_event (see
views.py) since it needs fine-grained control over lockout state. These
signal handlers exist purely to make sure /admin/ site logins — a
completely separate auth path Django provides out of the box — also land
in the same audit trail, so the log isn't blind to that surface.
"""
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from audit.models import AuditLog
from audit.utils import log_event


@receiver(user_logged_in)
def on_admin_login(sender, request, user, **kwargs):
    if request.path.startswith("/admin/"):
        log_event(request, AuditLog.Event.LOGIN_SUCCESS, user=user, metadata={"surface": "admin_site"})


@receiver(user_logged_out)
def on_admin_logout(sender, request, user, **kwargs):
    if user and request.path.startswith("/admin/"):
        log_event(request, AuditLog.Event.LOGOUT, user=user, metadata={"surface": "admin_site"})


@receiver(user_login_failed)
def on_admin_login_failed(sender, credentials, request=None, **kwargs):
    if request and request.path.startswith("/admin/"):
        log_event(
            request,
            AuditLog.Event.LOGIN_FAILED,
            username_attempted=credentials.get("username", ""),
            metadata={"surface": "admin_site"},
        )
