from rest_framework import permissions
from rest_framework.generics import ListAPIView

from .models import AuditLog
from .serializers import AuditLogSerializer


class AuditLogListView(ListAPIView):
    """
    Read-only, staff-only view into the audit trail. This is the closest
    thing this project has to a "SIEM dashboard feed" — a SOC-style
    reviewer can filter by event type or IP to spot brute-force patterns
    (e.g. many `login_failed` rows from one IP in a short window).

    Supports simple query params: ?event=login_failed&ip_address=1.2.3.4
    """

    serializer_class = AuditLogSerializer
    permission_classes = (permissions.IsAdminUser,)

    def get_queryset(self):
        qs = AuditLog.objects.select_related("user").all()
        event = self.request.query_params.get("event")
        ip_address = self.request.query_params.get("ip_address")
        username = self.request.query_params.get("username")
        if event:
            qs = qs.filter(event=event)
        if ip_address:
            qs = qs.filter(ip_address=ip_address)
        if username:
            qs = qs.filter(user__username__icontains=username)
        return qs[:500]
