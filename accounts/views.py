from django.conf import settings
from django.contrib.auth import authenticate
from rest_framework import generics, permissions, status
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenRefreshView

from audit.models import AuditLog
from audit.utils import log_event

from .models import User
from .serializers import (
    ChangePasswordSerializer,
    LoginSerializer,
    RegisterSerializer,
    UserSerializer,
)


class RegisterView(generics.CreateAPIView):
    """POST /api/auth/register/ — public, tightly rate-limited."""

    queryset = User.objects.all()
    serializer_class = RegisterSerializer
    permission_classes = (permissions.AllowAny,)
    throttle_scope = "register"

    def create(self, request, *args, **kwargs):
        response = super().create(request, *args, **kwargs)
        log_event(request, AuditLog.Event.REGISTER, username_attempted=request.data.get("username", ""))
        return response


class LoginView(APIView):
    """
    POST /api/auth/login/ — issues access + refresh JWT pair.

    Deliberately returns the SAME generic error message for "user doesn't
    exist", "wrong password", and "account locked" pre-authentication, to
    avoid username enumeration (OWASP Top 10 A07). The *reason* is only
    ever recorded server-side in the audit log, never in the HTTP response.
    """

    permission_classes = (permissions.AllowAny,)
    throttle_scope = "login"

    GENERIC_ERROR = "Invalid credentials or account temporarily locked."

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        username = serializer.validated_data["username"]
        password = serializer.validated_data["password"]

        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            log_event(request, AuditLog.Event.LOGIN_FAILED, username_attempted=username,
                      metadata={"reason": "no_such_user"})
            return Response({"detail": self.GENERIC_ERROR}, status=status.HTTP_401_UNAUTHORIZED)

        if user.is_locked():
            log_event(request, AuditLog.Event.LOGIN_FAILED, user=user,
                      metadata={"reason": "account_locked"})
            return Response({"detail": self.GENERIC_ERROR}, status=status.HTTP_401_UNAUTHORIZED)

        authenticated_user = authenticate(request, username=username, password=password)

        if authenticated_user is None:
            user.register_failed_attempt(
                max_attempts=settings.MAX_FAILED_LOGIN_ATTEMPTS,
                lockout_minutes=settings.ACCOUNT_LOCKOUT_MINUTES,
            )
            if user.is_locked():
                log_event(request, AuditLog.Event.ACCOUNT_LOCKED, user=user,
                          metadata={"failed_attempts": user.failed_login_attempts})
            else:
                log_event(request, AuditLog.Event.LOGIN_FAILED, user=user,
                          metadata={"reason": "bad_password",
                                    "failed_attempts": user.failed_login_attempts})
            return Response({"detail": self.GENERIC_ERROR}, status=status.HTTP_401_UNAUTHORIZED)

        # Successful login: clear the lockout counter and issue tokens.
        user.reset_failed_attempts()
        refresh = RefreshToken.for_user(user)
        log_event(request, AuditLog.Event.LOGIN_SUCCESS, user=user)

        return Response({
            "access": str(refresh.access_token),
            "refresh": str(refresh),
            "user": UserSerializer(user).data,
        })


class LogoutView(APIView):
    """
    POST /api/auth/logout/ — blacklists the given refresh token so it can
    never be used again, even though its expiry hasn't passed yet.
    """

    permission_classes = (permissions.IsAuthenticated,)

    def post(self, request):
        refresh_token = request.data.get("refresh")
        if not refresh_token:
            return Response({"detail": "refresh token is required."}, status=status.HTTP_400_BAD_REQUEST)
        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
        except TokenError:
            return Response({"detail": "Token is invalid or already blacklisted."},
                             status=status.HTTP_400_BAD_REQUEST)

        log_event(request, AuditLog.Event.LOGOUT, user=request.user)
        return Response(status=status.HTTP_205_RESET_CONTENT)


class AuditedTokenRefreshView(TokenRefreshView):
    """
    Wraps simplejwt's refresh view purely to write an audit log row on
    success — rotation + blacklist behaviour itself comes from SIMPLE_JWT
    settings, not from code here.
    """

    throttle_scope = "token_refresh"

    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)
        if response.status_code == 200:
            log_event(request, AuditLog.Event.TOKEN_REFRESH)
        return response


class ChangePasswordView(APIView):
    """POST /api/auth/change-password/ — requires the current password."""

    permission_classes = (permissions.IsAuthenticated,)
    throttle_scope = "password_change"

    def post(self, request):
        serializer = ChangePasswordSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        user = request.user

        if not user.check_password(serializer.validated_data["old_password"]):
            log_event(request, AuditLog.Event.LOGIN_FAILED, user=user,
                      metadata={"reason": "wrong_current_password_on_change"})
            return Response({"detail": "Current password is incorrect."}, status=status.HTTP_400_BAD_REQUEST)

        user.set_password(serializer.validated_data["new_password"])
        user.save(update_fields=["password"])
        log_event(request, AuditLog.Event.PASSWORD_CHANGED, user=user)
        return Response({"detail": "Password updated successfully."})


class MeView(generics.RetrieveAPIView):
    """GET /api/auth/me/ — the authenticated user's own profile."""

    serializer_class = UserSerializer
    permission_classes = (permissions.IsAuthenticated,)

    def get_object(self):
        return self.request.user
