# Part of invenio-remote-user-data-kcworks
# Copyright (C) 2023-2026, MESH Research
#
# invenio-remote-user-data-kcworks is free software; you can redistribute
# and/or modify it under the terms of the MIT License; see LICENSE file
# for more details.

"""Unit tests for selective profile-field sync helpers."""

from types import SimpleNamespace

import pytest

from invenio_remote_user_data_kcworks.utils.profile_field_filter import (
    field_needs_update,
    local_field_is_empty,
    local_only_field_value,
    valid_only_field,
)


def test_valid_only_field_accepts_known_names():
    """Known syncable field names are returned stripped."""
    assert valid_only_field(" avatar_url ") == "avatar_url"
    assert valid_only_field("email") == "email"
    assert valid_only_field("memberships") == "memberships"


def test_valid_only_field_rejects_unknown_names():
    """Unknown field names raise ValueError."""
    with pytest.raises(ValueError, match="Unknown only_field"):
        valid_only_field("not_a_real_field")


def test_local_field_is_empty_for_profile_and_top_level():
    """Missing / blank values count as empty; set values do not."""
    empty_user = SimpleNamespace(
        email="",
        username="alice",
        user_profile={"avatar_url": "  ", "identifier_orcid": None},
    )
    assert local_field_is_empty(empty_user, "email") is True
    assert local_field_is_empty(empty_user, "avatar_url") is True
    assert local_field_is_empty(empty_user, "identifier_orcid") is True
    assert local_field_is_empty(empty_user, "username") is False

    filled = SimpleNamespace(
        email="a@example.org",
        username="alice",
        user_profile={"avatar_url": "https://example.org/a.png"},
    )
    assert local_field_is_empty(filled, "email") is False
    assert local_field_is_empty(filled, "avatar_url") is False
    assert local_only_field_value(filled, "avatar_url") == "https://example.org/a.png"


def test_field_needs_update_reads_nested_and_top_level_diffs():
    """Sparse diffs are checked at the correct nesting level."""
    changes = {
        "email": "new@example.org",
        "user_profile": {"avatar_url": "https://example.org/a.png"},
    }
    assert field_needs_update(changes, "email") is True
    assert field_needs_update(changes, "avatar_url") is True
    assert field_needs_update(changes, "identifier_orcid") is False
    assert field_needs_update({}, "avatar_url") is False
