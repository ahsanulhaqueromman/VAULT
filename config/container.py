"""Composition root: the one place that picks an adapter for every port and builds the use cases.

Presentation (and the not-yet-migrated tiers) ask this module for use cases; nothing else imports
infrastructure adapters by name. Tests build the use cases with in-memory fakes instead.
"""
from functools import lru_cache


@lru_cache(maxsize=1)
def accounts():
    from application.accounts.use_cases import AccountUseCases
    from infrastructure.accounts import adapters
    from infrastructure.accounts.queries import DjangoAccountQueries
    return AccountUseCases(repo=adapters.DjangoUserRepository(), passwords=adapters.DjangoPasswordChecker(),
                           throttle=adapters.CacheLoginThrottle(), sessions=adapters.DjangoSessionRevoker(),
                           uow=adapters.DjangoUnitOfWork(), queries=DjangoAccountQueries())


@lru_cache(maxsize=1)
def web_sessions():
    from infrastructure.accounts.adapters import WebSessions
    return WebSessions()


@lru_cache(maxsize=1)
def devices():
    from application.devices.use_cases import DeviceUseCases
    from infrastructure.devices.initial_backup import JobRunnerInitialBackup
    from infrastructure.devices.repositories import DjangoDeviceRepository
    from infrastructure.shared.secret_box import FernetSecretBox
    return DeviceUseCases(repo=DjangoDeviceRepository(), box=FernetSecretBox(),
                          initial_backup=JobRunnerInitialBackup())
