from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin

from .models import User


@admin.register(User)
class UserAdmin(DjangoUserAdmin):
    list_display = ("username", "email", "is_staff", "is_active", "failed_login_attempts", "locked_until")
    readonly_fields = ("failed_login_attempts", "locked_until")
    fieldsets = DjangoUserAdmin.fieldsets + (
        ("Brute-force lockout state", {"fields": ("failed_login_attempts", "locked_until")}),
    )
