# Part of invenio-remote-user-data-kcworks
# Copyright (C) 2023-2026, MESH Research
#
# invenio-remote-user-data-kcworks is free software; you can redistribute
# and/or modify it under the terms of the MIT License; see LICENSE file
# for more details.

"""Helpers for selective Profiles → KCWorks user field updates."""

from collections.abc import Mapping
from typing import Any

from invenio_accounts.models import User

# Top-level User columns that Profiles sync can change.
TOP_LEVEL_SYNC_FIELDS = frozenset({"email", "username"})

# Keys under `user.user_profile` that Profiles sync can change.
USER_PROFILE_SYNC_FIELDS = frozenset({
    "affiliations",
    "avatar_url",
    "display_name",
    "full_name",
    "identifier_kc_username",
    "identifier_orcid",
    "memberships",
    "name_parts",
})

ALLOWED_ONLY_FIELDS = TOP_LEVEL_SYNC_FIELDS | USER_PROFILE_SYNC_FIELDS


def valid_only_field(field: str) -> str:
    """Normalize and validate a `--only-field` name.

    Args:
        field: Field name from the CLI or caller.

    Returns:
        The stripped field name.

    Raises:
        ValueError: If `field` is empty or not in `ALLOWED_ONLY_FIELDS`.
    """
    name = (field or "").strip()
    if not name:
        raise ValueError("only_field must be a non-empty field name")
    if name not in ALLOWED_ONLY_FIELDS:
        allowed = ", ".join(sorted(ALLOWED_ONLY_FIELDS))
        raise ValueError(f"Unknown only_field={name!r}. Allowed: {allowed}")
    return name


def local_only_field_value(user: User, field: str) -> Any:
    """Return the local value for a syncable field.

    Args:
        user: Local KCWorks user.
        field: A name from `ALLOWED_ONLY_FIELDS`.

    Returns:
        The local column or `user_profile` value (may be `None`).
    """
    field = valid_only_field(field)
    if field in TOP_LEVEL_SYNC_FIELDS:
        return getattr(user, field, None)
    profile = user.user_profile or {}
    return profile.get(field)


def local_field_is_empty(user: User, field: str) -> bool:
    """Return whether the local value for `field` is missing or blank.

    Strings are empty when missing, `None`, or whitespace-only. Other
    types are empty when falsy.

    Args:
        user: Local KCWorks user.
        field: A name from `ALLOWED_ONLY_FIELDS`.

    Returns:
        `True` when the local field should be treated as empty.
    """
    value = local_only_field_value(user, field)
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    return not value


def field_needs_update(user_changes: Mapping[str, Any], field: str) -> bool:
    """Return whether a sparse user-changes dict includes `field`.

    Args:
        user_changes: Sparse diff from `CILogonHelpers.calculate_user_changes`.
        field: A name from `ALLOWED_ONLY_FIELDS`.

    Returns:
        `True` when applying the remote profile would change `field`.
    """
    field = valid_only_field(field)
    if field in TOP_LEVEL_SYNC_FIELDS:
        return field in user_changes
    profile_changes = user_changes.get("user_profile") or {}
    return isinstance(profile_changes, Mapping) and field in profile_changes
