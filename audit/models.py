from django.conf import settings
from django.db import models


class AuditLog(models.Model):
    class Event(models.TextChoices):
        REGISTER = "register", "User registered"
        LOGIN_SUCCESS = "login_success", "Login succeeded"
        LOGIN_FAILED = "login_failed", "Login failed"
        ACCOUNT_LOCKED = "account_locked", "Account locked (too many failed attempts)"
        LOGOUT = "logout", "User logged out"
        TOKEN_REFRESH = "token_refresh", "Access token refreshed"
        PASSWORD_CHANGED = "password_changed", "Password changed"
        UNAUTHORIZED_ACCESS = "unauthorized_access", "Unauthorized access attempt"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_logs",
    )
    # Kept even when user is null/deleted, since "someone tried to log in as
    # 'admin' from this IP repeatedly" is exactly what a SOC-style review
    # of this table needs to answer.
    username_attempted = models.CharField(max_length=150, blank=True)
    event = models.CharField(max_length=32, choices=Event.choices)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=512, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["event", "created_at"]),
            models.Index(fields=["ip_address", "created_at"]),
        ]

    def __str__(self) -> str:
        who = self.user.username if self.user else (self.username_attempted or "unknown")
        return f"[{self.created_at:%Y-%m-%d %H:%M:%S}] {self.event} - {who} ({self.ip_address})"
