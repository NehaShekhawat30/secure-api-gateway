from django.contrib import admin
from django.http import JsonResponse
from django.urls import include, path

def home(request):
    return JsonResponse({
        "message": "Secure API Gateway is running!",
        "status": "OK"
    })

urlpatterns = [
    path("", home),
    path("admin/", admin.site.urls),
    path("api/auth/", include("accounts.urls")),
    path("api/audit/", include("audit.urls")),
]