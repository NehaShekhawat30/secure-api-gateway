from django.contrib import admin

from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("created_at", "event", "user", "username_attempted", "ip_address")
    list_filter = ("event", "created_at")
    search_fields = ("username_attempted", "ip_address", "user__username")
    readonly_fields = [f.name for f in AuditLog._meta.fields]

    def has_add_permission(self, request):
        # Audit logs are written exclusively by the application, never
        # hand-created — an editable audit trail isn't an audit trail.
        return False

    def has_change_permission(self, request, obj=None):
        return False
