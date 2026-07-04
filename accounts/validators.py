import re

from django.core.exceptions import ValidationError


class ComplexityValidator:
    """
    Requires at least one uppercase letter, one lowercase letter, one digit,
    and one special character, on top of Django's built-in length/common
    password/similarity checks. Maps to OWASP ASVS 2.1 password strength
    requirements.
    """

    def validate(self, password, user=None):
        errors = []
        if not re.search(r"[A-Z]", password):
            errors.append("Password must contain at least one uppercase letter.")
        if not re.search(r"[a-z]", password):
            errors.append("Password must contain at least one lowercase letter.")
        if not re.search(r"\d", password):
            errors.append("Password must contain at least one digit.")
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=\[\]/\\;'`~]", password):
            errors.append("Password must contain at least one special character.")
        if errors:
            raise ValidationError(errors)

    def get_help_text(self):
        return (
            "Your password must include an uppercase letter, a lowercase "
            "letter, a digit, and a special character."
        )
