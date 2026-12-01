"""Roles and what each may do (ticket D1).

The role and permission names are a proposal, to be checked against the
specification's user roles before Sprint 2 builds registration on them.
Anyone may use the public check without an account, so it has no permission.
"""

from enum import Enum
from typing import Dict, FrozenSet


class Role(Enum):
    ADMIN = "admin"
    REGULATOR = "regulator"
    MAKER = "maker"
    IMPORTER = "importer"
    DISTRIBUTOR = "distributor"
    RETAILER = "retailer"
    VENDOR = "vendor"
    VENUE = "venue"


class PermissionDenied(Exception):
    pass


_TRADERS = {Role.MAKER, Role.IMPORTER, Role.DISTRIBUTOR, Role.RETAILER}

PERMISSIONS: Dict[str, FrozenSet[Role]] = {
    "account.create": frozenset({Role.ADMIN}),
    "account.suspend": frozenset({Role.ADMIN}),
    "account.change_own_pin": frozenset(Role),
    "audit.read": frozenset({Role.ADMIN, Role.REGULATOR}),
    # Key changes need two different people to approve (ticket E1). Which role
    # holds this is tied to the open decision on the root key holder.
    "key.request": frozenset({Role.ADMIN}),
    "key.approve": frozenset({Role.ADMIN}),
    "party.approve": frozenset({Role.REGULATOR}),
    "case.view": frozenset({Role.REGULATOR}),
    "case.update": frozenset({Role.REGULATOR}),
    "batch.register": frozenset({Role.MAKER, Role.IMPORTER}),
    "code.order": frozenset({Role.MAKER, Role.IMPORTER}),
    "line.report": frozenset({Role.MAKER, Role.IMPORTER}),
    "batch.release": frozenset({Role.MAKER, Role.IMPORTER}),
    "shipment.send": frozenset(_TRADERS),
    "shipment.receive": frozenset(_TRADERS),
    "sale.record": frozenset({Role.RETAILER, Role.VENDOR, Role.VENUE}),
}


def can(role: Role, permission: str) -> bool:
    if permission not in PERMISSIONS:
        raise KeyError(f"unknown permission: {permission}")
    return role in PERMISSIONS[permission]


def require(role: Role, permission: str) -> None:
    if not can(role, permission):
        raise PermissionDenied(f"{role.value} may not {permission}")
