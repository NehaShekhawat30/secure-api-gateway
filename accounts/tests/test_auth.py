from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from audit.models import AuditLog

User = get_user_model()

STRONG_PASSWORD = "C0rrect!Horse9"


class BaseAPITestCase(APITestCase):
    """
    Clears DRF's throttle cache before each test. Without this, the scoped
    login throttle (10/min) persists across test methods within the same
    process and starts returning 429s a few tests in — a test-isolation
    artifact, not a bug in the throttle itself.
    """

    def setUp(self):
        cache.clear()
        super().setUp()


class RegistrationTests(BaseAPITestCase):
    def test_register_success(self):
        url = reverse("register")
        payload = {"username": "neha", "email": "neha@example.com", "password": STRONG_PASSWORD}
        response = self.client.post(url, payload)
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertTrue(User.objects.filter(username="neha").exists())
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.REGISTER).exists())

    def test_register_rejects_weak_password(self):
        url = reverse("register")
        payload = {"username": "weakuser", "email": "weak@example.com", "password": "password123"}
        response = self.client.post(url, payload)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertFalse(User.objects.filter(username="weakuser").exists())

    def test_register_rejects_password_missing_special_char(self):
        url = reverse("register")
        payload = {"username": "user2", "email": "user2@example.com", "password": "NoSpecial123"}
        response = self.client.post(url, payload)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)


class LoginAndLockoutTests(BaseAPITestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user(username="neha", email="neha@example.com", password=STRONG_PASSWORD)
        self.url = reverse("login")

    def test_login_success_issues_tokens(self):
        response = self.client.post(self.url, {"username": "neha", "password": STRONG_PASSWORD})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh", response.data)
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.LOGIN_SUCCESS, user=self.user).exists())

    def test_login_wrong_password_returns_generic_error(self):
        response = self.client.post(self.url, {"username": "neha", "password": "wrongpass"})
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(response.data["detail"], "Invalid credentials or account temporarily locked.")

    def test_nonexistent_user_returns_same_generic_error(self):
        # Same message/status as a wrong password — no username enumeration.
        response = self.client.post(self.url, {"username": "ghost", "password": "whatever"})
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(response.data["detail"], "Invalid credentials or account temporarily locked.")

    @override_settings(MAX_FAILED_LOGIN_ATTEMPTS=3, ACCOUNT_LOCKOUT_MINUTES=15)
    def test_account_locks_after_max_failed_attempts(self):
        for _ in range(3):
            self.client.post(self.url, {"username": "neha", "password": "wrongpass"})

        self.user.refresh_from_db()
        self.assertTrue(self.user.is_locked())

        # Even the CORRECT password is now rejected while locked.
        response = self.client.post(self.url, {"username": "neha", "password": STRONG_PASSWORD})
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertTrue(AuditLog.objects.filter(event=AuditLog.Event.ACCOUNT_LOCKED, user=self.user).exists())

    def test_successful_login_resets_failed_attempt_counter(self):
        self.client.post(self.url, {"username": "neha", "password": "wrongpass"})
        self.user.refresh_from_db()
        self.assertEqual(self.user.failed_login_attempts, 1)

        self.client.post(self.url, {"username": "neha", "password": STRONG_PASSWORD})
        self.user.refresh_from_db()
        self.assertEqual(self.user.failed_login_attempts, 0)


class TokenRefreshAndLogoutTests(BaseAPITestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user(username="neha", email="neha@example.com", password=STRONG_PASSWORD)
        login = self.client.post(reverse("login"), {"username": "neha", "password": STRONG_PASSWORD})
        self.access = login.data["access"]
        self.refresh = login.data["refresh"]

    def test_refresh_rotates_token_and_old_one_is_blacklisted(self):
        response = self.client.post(reverse("token-refresh"), {"refresh": self.refresh})
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        new_refresh = response.data["refresh"]
        self.assertNotEqual(new_refresh, self.refresh)

        # The original refresh token must now be rejected (rotation + blacklist).
        reuse_attempt = self.client.post(reverse("token-refresh"), {"refresh": self.refresh})
        self.assertEqual(reuse_attempt.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_logout_blacklists_refresh_token(self):
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.access}")
        response = self.client.post(reverse("logout"), {"refresh": self.refresh})
        self.assertEqual(response.status_code, status.HTTP_205_RESET_CONTENT)

        reuse_attempt = self.client.post(reverse("token-refresh"), {"refresh": self.refresh})
        self.assertEqual(reuse_attempt.status_code, status.HTTP_401_UNAUTHORIZED)

    def test_me_endpoint_requires_authentication(self):
        response = self.client.get(reverse("me"))
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.access}")
        response = self.client.get(reverse("me"))
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["username"], "neha")


class ChangePasswordTests(BaseAPITestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user(username="neha", email="neha@example.com", password=STRONG_PASSWORD)
        login = self.client.post(reverse("login"), {"username": "neha", "password": STRONG_PASSWORD})
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {login.data['access']}")

    def test_change_password_requires_correct_old_password(self):
        response = self.client.post(reverse("change-password"), {
            "old_password": "wrongold",
            "new_password": "NewStr0ng!Pass",
        })
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_change_password_success(self):
        response = self.client.post(reverse("change-password"), {
            "old_password": STRONG_PASSWORD,
            "new_password": "NewStr0ng!Pass",
        })
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("NewStr0ng!Pass"))


class AuditLogAccessTests(BaseAPITestCase):
    def setUp(self):
        super().setUp()
        self.regular_user = User.objects.create_user(username="neha", email="neha@example.com", password=STRONG_PASSWORD)
        self.admin_user = User.objects.create_superuser(username="admin", email="admin@example.com", password=STRONG_PASSWORD)

    def test_regular_user_cannot_view_audit_logs(self):
        login = self.client.post(reverse("login"), {"username": "neha", "password": STRONG_PASSWORD})
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {login.data['access']}")
        response = self.client.get(reverse("audit-log-list"))
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_admin_can_view_audit_logs(self):
        login = self.client.post(reverse("login"), {"username": "admin", "password": STRONG_PASSWORD})
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {login.data['access']}")
        response = self.client.get(reverse("audit-log-list"))
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertGreater(len(response.data), 0)
