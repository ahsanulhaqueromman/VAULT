from django.contrib.auth.models import AbstractUser
from django.db import models
from django.db.models.functions import Lower

from domain.accounts import entities as domain_roles


class Role(models.TextChoices):
    VIEWER = "viewer", "Viewer"          # reads everything
    OPERATOR = "operator", "Operator"    # + adds/edits devices and runs backups
    ADMIN = "admin", "Administrator"     # + deletes, manages users and settings


ROLE_LEVEL = domain_roles.ROLE_LEVEL           # the rule lives in the domain; kept here for old imports


class User(AbstractUser):
    """Django's user plus a role. User names are unique ignoring upper/lower case."""
    role = models.CharField(max_length=10, choices=Role.choices, default=Role.VIEWER)

    class Meta:
        constraints = [models.UniqueConstraint(Lower("username"), name="accounts_user_username_ci_unique")]

    def has_role(self, minimum):
        """True when this user is active and their role is at least `minimum` ('viewer', 'operator' or 'admin')."""
        return domain_roles.role_allows(self.role, self.is_active, minimum)

    def save(self, *args, **kwargs):
        if self.is_superuser:                # users made with `createsuperuser` are administrators
            self.role = Role.ADMIN
        super().save(*args, **kwargs)


class ThrottleWindow(models.Model):
    """One shared failure window or temporary lock per sign-in or password-change key."""
    key = models.CharField(primary_key=True, max_length=64)
    failures = models.PositiveSmallIntegerField()
    locked = models.BooleanField(default=False)
    expires_at = models.DateTimeField(db_index=True)
