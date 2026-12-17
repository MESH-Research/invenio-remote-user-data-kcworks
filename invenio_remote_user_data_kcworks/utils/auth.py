# This file is part of the invenio-remote-user-data-kcworks package.
# Copyright (C) 2023-2026, MESH Research.
#
# invenio-remote-user-data-kcworks is free software; you can redistribute it
# and/or modify it under the terms of the MIT License; see
# LICENSE file for more details.

"""User identity / CILogon authentication helpers."""

import datetime
import json
import os
from collections.abc import Iterable, Mapping
from typing import Any, cast
from urllib.parse import urlencode, urlparse, urlunparse

import invenio_oauthclient
from flask import current_app as app
from invenio_accounts import current_accounts
from invenio_accounts.models import Role, User, UserIdentity
from invenio_db import db
from invenio_group_collections_kcworks.utils import (
    format_group_role_name,
    get_configured_remote_group_role_labels,
)

from ..errors import UserCreationFailed
from ..services.group_roles import GroupRolesService
from ..services.user_profile import UserProfileService
from ..types.auth import AccountInfo
from ..types.profiles_api import APIResponse, Profile
from ..types.users import (
    CalculatedUserDataDict,
    GroupChangesDict,
    UpdateLocalUserDataResultDict,
    UserChangesDict,
)

# Profiles network-membership flags become Invenio roles named
# `network---<key>` (e.g. `network---MLA`).
NETWORK_MEMBERSHIP_ROLE_PREFIX = "network---"


def network_membership_role_name(key: str) -> str:
    """Return the local role name for a Profiles membership key.

    Args:
        key: Membership dictionary key from Profiles (e.g. `MLA`).

    Returns:
        Role name `network---<key>`.
    """
    return f"{NETWORK_MEMBERSHIP_ROLE_PREFIX}{key}"


class UserIdentifierHelpers:
    """Helper functions in handling user identifiers."""

    @classmethod
    def username_from_user(cls, user: User | None) -> str | None:
        """Read the KC member name off a `User`.

        Prefers `user.user_profile["identifier_kc_username"]` (the
        canonical Profiles-side username) and falls back to
        `user.username` for legacy local accounts where the profile
        field was never populated. Returns `None` when both are empty.

        Returns:
            The resolved KC username, or `None`.
        """
        if user is None:
            return None
        profile = user.user_profile or {}
        candidate = (profile.get("identifier_kc_username") or "").strip()
        if candidate:
            return candidate
        fallback = (user.username or "").strip()
        return fallback or None

    @classmethod
    def resolve_kc_username(
        cls,
        sub: str | None,
        user: User | None,
        *,
        method: str | None = None,
    ) -> str | None:
        """Resolve a KC member name for status callback purposes.

        When the caller already knows the KC member name (e.g. a
        username-based webhook path), pass it to `_send_status` as
        `kc_username` instead of using this helper.

        Otherwise this helper performs the resolution chain:

        1. If a local `user` is already in hand, read from it directly
           (preferring `user_profile["identifier_kc_username"]`, with
           `user.username` as a legacy fallback).
        2. Otherwise look up `UserIdentity(method=..., id=sub)`,
           hydrate the corresponding `User`, and read the member name
           off it.

        Returns `None` when no member name can be resolved (e.g. an
        early failure in `do_user_created` before the local user has
        been created); callers may still send a status callback using
        `sub` alone (URL `unknown` slot) or an explicit `kc_username`.

        Args:
            sub: The OAuth `sub` from the webhook (`UserIdentity.id`).
            user: The matched/created local user, or `None`.
            method: Optional `UserIdentity.method` to disambiguate the
                sub lookup when no `user` is supplied.

        Returns:
            A non-empty KC member name, or `None`.
        """
        if user is not None:
            return cls.username_from_user(user)
        if not sub:
            return None
        query = UserIdentity.query.filter_by(id=sub)
        if method:
            query = query.filter_by(method=method)
        user_identity = query.first()
        if user_identity is None:
            return None
        looked_up = User.query.get(user_identity.id_user)
        return cls.username_from_user(looked_up)


class CILogonHelpers:
    """CILogon helper functions."""

    @staticmethod
    def _diff_between_nested_dicts(original, update):
        """Return the difference between two nested dictionaries.

        At present doesn't distinguish between additions and removals
        from lists
        """  # noqa
        diff = {}
        if not original:
            return update
        else:
            for key, value in update.items():
                if isinstance(value, dict):
                    diff[key] = CILogonHelpers._diff_between_nested_dicts(
                        original.get(key, {}), value
                    )
                elif isinstance(value, list):
                    diff[key] = [i for i in value if i not in original.get(key, [])] + [
                        x for x in original.get(key, []) if x not in value
                    ]
                else:
                    if original.get(key) != value:
                        diff[key] = value
            diff = {k: v for k, v in diff.items() if v}
            return diff

    @staticmethod
    def build_association_url(id_token) -> str:
        """Build the association URL.

        Returns:
            str: The url with encoded params as a string.
        """
        # Lazy import to break the auth <-> broker circular dependency:
        # broker.py imports CILogonHelpers from this module at top level,
        # so we cannot import SecureParamEncoder from broker.py at top level here.
        from .broker import SecureParamEncoder

        base_url = app.config.get("IDMS_BASE_ASSOCIATION_URL")
        params = {"userinfo": id_token}

        # encode the query string
        encoder = SecureParamEncoder(os.getenv("COMMONS_PROFILES_API_TOKEN") or "")

        encoded_params = {"userinfo": encoder.encode(params)}
        query_string = urlencode(encoded_params)
        parsed_url = urlparse(base_url)

        # Reconstruct the URL
        return urlunparse((
            parsed_url.scheme,
            parsed_url.netloc,
            parsed_url.path,
            parsed_url.params,
            query_string,
            parsed_url.fragment,
        ))

    @staticmethod
    def get_user_from_account_info(account_info: AccountInfo) -> User | None:
        """Retrieve user object for the given request.

        Parameters:
            account_info (AccountInfo): External account payload
                ('external_id', 'external_method', 'email', 'orcid',
                'kc_username').

        Returns:
            An invenio_accounts.models.User instance or None.
        """
        if not account_info:
            return None

        # Try external ID first
        user = CILogonHelpers._try_get_user_by_external_id(account_info)
        if isinstance(user, User):
            app.logger.debug("User found by external ID (CILogon)")
            return user

        # Try ORCID lookup before kc username (more universal)
        user = CILogonHelpers._try_get_user_by_orcid(account_info.orcid)
        if isinstance(user, User):
            app.logger.debug("User found by ORCID")
            return user

        # Try KC username lookup before email (more reliable)
        user = CILogonHelpers.try_get_user_by_kc_username(
            account_info.kc_username,
            account_info.external_method,
        )
        # kc_username check can return a list of Users.
        # A single match is definitive; multiple matches are ambiguous so we
        # fall through to email rather than picking arbitrarily.
        if isinstance(user, User):
            app.logger.debug("User found by KC username")
            return user
        if isinstance(user, list):
            if len(user) == 1:
                app.logger.debug("User found by KC username")
                return user[0]
            app.logger.error(
                f"Multiple users found with KC username {account_info.kc_username}"
            )

        # Try email lookup (do not log full AccountInfo / email — PII)
        app.logger.debug(
            "Trying email lookup for account_info external_id=%r "
            "kc_username=%r has_email=%s",
            account_info.external_id,
            account_info.kc_username,
            bool(account_info.email),
        )
        user = CILogonHelpers._try_get_user_by_email(account_info.email)
        if isinstance(user, User):
            app.logger.debug("User found by email (user_id=%s)", user.id)
            return user

        app.logger.debug("No user found for account info.")

        return None

    @staticmethod
    def _try_get_user_by_external_id(account_info: AccountInfo) -> User | None:
        """Try to get user by external ID.

        Returns:
            User: A matching User when one exists.
            None: None when no matching user exists.
        """
        try:
            return_value = UserIdentity.get_user(
                account_info.external_method, account_info.external_id
            )
            return return_value
        except Exception:
            pass
        return None

    @staticmethod
    def _try_get_user_by_orcid(orcid: str | None) -> User | None:
        """Try to get user by ORCID.

        Returns:
            User: A matching User when one exists.
            None: None when no matching user exists.
        """
        if not orcid:
            return None

        try:
            return User.query.filter(
                User._user_profile.op("->>")("identifier_orcid") == orcid
            ).one_or_none()
        except Exception:
            pass
        return None

    @staticmethod
    def try_get_user_by_kc_username(
        kc_username: str | None, external_method: str | None
    ) -> User | list[User] | None:
        """Try to get user by KC username.

        Returns:
            User: if a matching user is found.
            list[User]: if multiple matching users are found.
            None: if no matching users are found.
        """
        app.logger.debug(
            f"in try_get_user_by_kc_username: looking for {kc_username} with "
            f"{external_method}"
        )
        if not kc_username:
            return None

        try:
            # try profile field
            user = User.query.filter(
                User._user_profile.op("->>")("identifier_kc_username") == kc_username
            ).all()
            app.logger.debug(f"user with kc id in profile field: {user}")

            # try legacy external identifier (used to use kc id as sub id)
            if external_method and not user:
                user = UserIdentity.get_user("knowledgeCommons", kc_username)
                app.logger.debug(f"user with kc id as legacy external id: {user}")

            # try with username as a direct valid kc identifier
            if not user:
                user = User.query.filter_by(username=f"{kc_username}").one_or_none()
                app.logger.debug(f"user with username as kc id: {user}")

            # try with kc prefix
            if external_method and not user:
                user = User.query.filter_by(
                    username=f"knowledgeCommons-{kc_username}"
                ).one_or_none()
                app.logger.debug(f"user with username as kc id with prefix: {user}")
            if external_method and not user:
                user = User.query.filter_by(
                    username=f"knowledgecommons-{kc_username}"
                ).one_or_none()
                app.logger.debug(f"user with username as kc id with prefix: {user}")
            if user:
                return user
        except Exception:
            pass
        return None

    @staticmethod
    def _try_get_user_by_email(email: str | None) -> User | None:
        """Try to get user by email.

        Returns:
            User: A matching User when one exists.
            None: None when no matching user exists.
        """
        if not email:
            return None

        try:
            return User.query.filter_by(email=email).one_or_none()
        except Exception:
            pass
        return None

    @staticmethod
    def link_user_to_oauth_identifier(
        user: User, external_method: str, external_id: str
    ) -> None:
        """Ensure that a user has a linked identity with the  external ID."""
        # TODO: deduplicate this function
        app.logger.debug(f"linking {user.id} with {external_method}, {external_id}")
        existing_identity = UserIdentity.query.filter_by(
            method=external_method, id=external_id, id_user=user.id
        ).first()
        app.logger.debug(f"existing_identity: {existing_identity}")

        if existing_identity:
            app.logger.debug("User already has identity linked to CILogon")
        else:
            app.logger.debug("Creating new identity for CILogon")
            _ = UserIdentity.create(
                user=user, method=external_method, external_id=external_id
            )
            db.session.commit()
            app.logger.debug("New identity created")

    @staticmethod
    def _update_invenio_group_memberships(
        user: User, changed_memberships: Mapping[str, Any], **kwargs
    ) -> list[str]:
        """Update the user's group role memberships.

        If an added group role does not exist, it will be created. If a
        dropped group role does not exist, it will be ignored. If a
        dropped group role is left with no members, it will be deleted
        from the system roles.

        Returns:
            list: The updated list of group role names.
        """
        grouper = GroupRolesService(None)
        roles_list = cast(list[Role], list(cast(Iterable[Any], user.roles)))
        updated_local_groups = [r.name for r in roles_list]

        for group_name in changed_memberships["added_groups"]:
            group_role = grouper.find_or_create_group(group_name)
            if (
                group_role
                and grouper.add_user_to_group(group_role.name, user) is not None
            ):
                updated_local_groups.append(group_role.name)

        for group_name in changed_memberships["dropped_groups"]:
            group_role = grouper.find_group(group_name)

            if (
                group_role
                and grouper.remove_user_from_group(group_role, user) is not None
            ):
                updated_local_groups.remove(group_role.name)
                # NOTE: We don't delete the group role because that would
                # potentially disrupt roles being used for collections

        # previous list was a frozen copy of pre-update state
        new_roles_list = cast(list[Role], list(cast(Iterable[Any], user.roles)))
        assert set(updated_local_groups) == {r.name for r in new_roles_list}

        return updated_local_groups

    @staticmethod
    def update_local_user_data(
        user: User,
        new_data: CalculatedUserDataDict,
        user_changes: UserChangesDict,
        group_changes: Mapping[str, Any],
        remote_service: str,
        **kwargs,
    ) -> UpdateLocalUserDataResultDict:
        """Update Invenio user data for the supplied identity.

        Parameters:
            user (User): The user to be updated.
            new_data (CalculatedUserDataDict): The new user data.
            user_changes (UserChangesDict): Sparse diff of changed user fields.
            group_changes (dict): Group membership delta with keys
                'added_groups', 'dropped_groups', and 'unchanged_groups'.
            remote_service (str): The name of the remote service providing
                the user data update.
            **kwargs: Additional options forwarded to group-role update helpers.

        Returns:
            UpdateLocalUserDataResultDict: Result of applying updates. Has two
              keys:

            - user (UserChangesDict): Sparse diff of fields written to the
                database when user_changes was non-empty; otherwise an empty dict.
                May include top-level keys 'active', 'username', 'email',
                'preferences', and nested 'user_profile' (see
                UserChangesDict in types.py).
            - groups (list[str]): Role names representing the user's group
                memberships after this update (either from
                _update_invenio_group_memberships or unchanged groups).
        """
        updated_data: UpdateLocalUserDataResultDict = {"user": {}, "groups": []}
        if user_changes:
            if user.username != new_data["username"]:
                # FIXME: Workaround for potential username collision
                # with a legacy account.
                if len(User.query.filter_by(username=new_data["username"]).all()) == 0:
                    user.username = new_data["username"]
                else:
                    app.logger.error(
                        f"Could not update username from remote for user {user.id}. "
                        "Collision with existing KCWorks account."
                    )

            user.user_profile = new_data["user_profile"]
            user.preferences = new_data["preferences"]

            if user.email != new_data["email"]:
                # FIXME: Workaround for potential email collision
                # Shouldn't be necessary now that Profiles is sending
                # a primary_email, but keeping this in case.
                # if email changes, keep the old email as an
                # `identifier_email` in the user_profile
                if len(User.query.filter_by(email=new_data["email"]).all()) == 0:
                    user.user_profile["identifier_email"] = user.email
                    user.email = new_data["email"]
                else:
                    app.logger.error(
                        f"Could not update email from remote for user {user.id}. "
                        "Collision with existing KCWorks account."
                    )
            current_accounts.datastore.commit()
            updated_data["user"] = user_changes
        if group_changes.get("added_groups") or group_changes.get("dropped_groups"):
            updated_data["groups"] = CILogonHelpers._update_invenio_group_memberships(
                user, group_changes, **kwargs
            )
        else:
            updated_data["groups"] = group_changes["unchanged_groups"] or []

        return updated_data

    @staticmethod
    def calculate_user_changes(
        profile: APIResponse | Profile, user: User
    ) -> tuple[UserChangesDict, CalculatedUserDataDict]:
        """Calculate user-field changes from remote profile data.

        Parameters:
            profile (APIResponse | Profile): Remote profile payload as either a full
                API response wrapper or a direct profile object.
            user (User): Local Invenio user to compare against.

        Returns:
            tuple[UserChangesDict, CalculatedUserDataDict]: A pair of dicts.

            0 (UserChangesDict): Sparse diff between the local
               user state and the desired remote-backed state. Only keys that
               differ are present.

            1 (CalculatedUserDataDict): Full normalized data for a user after
               a successful application of the changes: Has the keys 'active',
               'username', 'email', 'preferences' (including visibility
               flags), and 'user_profile' nested dict with 'full_name',
               'display_name' (inverted), 'name_parts' (JSON string),
               'identifier_kc_username', optional 'affiliations',
               'identifier_orcid' and 'avatar_url', 'memberships'
               (JSON string), etc. (see CalculatedUserDataDict in
               types.py).
        """
        initial_user_data = {
            "username": user.username,
            "preferences": user.preferences,
            "roles": user.roles,
            "email": user.email,
            "active": user.active,
        }

        try:
            initial_user_data["user_profile"] = user.user_profile
        except ValueError:
            app.logger.error(
                f"Error fetching initial user profile data for user {user.id}. "
                f"Some data in db was invalid. Starting fresh with incoming "
                "data."
            )
            initial_user_data["user_profile"] = {}

        new_data: dict[str, Any] = {"active": True}
        new_data["user_profile"] = {**initial_user_data["user_profile"]}

        # reassign profile
        if isinstance(profile, APIResponse):
            profile = profile.data[0].profile

        remote_name_parts = {
            "first": profile.first_name,
            "last": profile.last_name,
        }
        new_data["user_profile"].update({
            "full_name": profile.name,
            "name_parts": json.dumps(remote_name_parts),
        })
        # Prefer local name-part overrides so remote re-sync does not
        # clobber a remembered split (same rule as UserProfileService).
        inverted = UserProfileService.compute_display_name_from_profile(
            new_data["user_profile"]
        )
        if inverted:
            new_data["user_profile"]["display_name"] = inverted
        if profile.institutional_affiliation:
            new_data["user_profile"]["affiliations"] = profile.institutional_affiliation
        if profile.orcid and profile.orcid != "":
            new_data["user_profile"]["identifier_orcid"] = profile.orcid
        # The Profiles avatar image URL (Gravatar or Profiles media). Cleared
        # when Profiles no longer reports one so a removed image does not
        # linger; the avatar endpoint then falls back to the letter icon.
        remote_avatar = (profile.avatar or "").strip()
        if remote_avatar:
            new_data["user_profile"]["avatar_url"] = remote_avatar
        elif new_data["user_profile"].get("avatar_url"):
            new_data["user_profile"]["avatar_url"] = ""
        new_data["user_profile"]["identifier_kc_username"] = profile.username
        # Profiles network flags (`{"MLA": false, ...}`). Stored as a JSON
        # string because extra `user_profile` values are indexed as keywords.
        new_data["user_profile"]["memberships"] = json.dumps(
            profile.memberships, sort_keys=True
        )
        new_data["username"] = profile.username
        new_data["email"] = profile.email
        # Copy before mutate: ``initial_user_data["preferences"]`` holds the
        # same object as ``user.preferences``. Updating in place would make
        # the sparse diff miss visibility changes.
        new_data["preferences"] = {
            **(user.preferences or {}),
            "visibility": "public",
            "email_visibility": "public",
        }
        user_changes = CILogonHelpers._diff_between_nested_dicts(
            initial_user_data, new_data
        )
        return cast("UserChangesDict", user_changes), cast(
            "CalculatedUserDataDict", new_data
        )

    @staticmethod
    def calculate_group_changes(
        profile: APIResponse | Profile, user
    ) -> GroupChangesDict:
        """Calculate the changes between the existing user and the data.

        Only remote-managed roles are compared: Knowledge Commons group roles
        (`knowledgeCommons---…`), configured admin roles, and network
        membership roles (`network---<key>`). A membership key with value
        `True` adds `network---<key>`; `False` or a missing key drops it.

        Returns:
            GroupChangesDict: Dictionary with three keys: `dropped_groups`,
              `added_groups`, and `unchanged_groups`. Each value is a list of
              group role names (strings).
        """
        local_groups = [r.name for r in user.roles]
        remote_groups = []

        group_changes: GroupChangesDict = {
            "dropped_groups": [],
            "added_groups": [],
            "unchanged_groups": local_groups,
        }

        if isinstance(profile, APIResponse):
            profile = profile.data[0].profile

        if profile and profile.groups:
            groups = [g for g in profile.groups]
            kc_idp = "knowledgeCommons"
            configured = get_configured_remote_group_role_labels(kc_idp)

            for g in groups:
                if configured and g.role not in configured:
                    app.logger.warning(
                        "Profile group role %r (group id=%r) is not listed in "
                        "REMOTE_USER_DATA_API_ENDPOINTS[%r]['groups']['group_roles']; "
                        "still syncing local role %s.",
                        g.role,
                        g.id,
                        kc_idp,
                        format_group_role_name(g.role, kc_idp, g.id)[0],
                    )
                role_string = format_group_role_name(
                    remote_role=g.role, idp=kc_idp, group_id=g.id
                )
                remote_groups.append(role_string[0])

        # Also add roles for admin to remote superusers
        if profile and profile.is_superadmin is True:
            remote_groups.extend(app.config.get("REMOTE_USER_DATA_ADMIN_ROLES", []))

        if profile and profile.memberships:
            remote_groups.extend(
                network_membership_role_name(key)
                for key, is_member in profile.memberships.items()
                if is_member
            )

        if remote_groups != local_groups:
            # Compare only remote-managed roles so local roles stay put.
            local_kc_groups = [
                g
                for g in local_groups
                if g.split("---")[0] == "knowledgeCommons"
                or g in app.config.get("REMOTE_USER_DATA_ADMIN_ROLES", [])
                or g.startswith(NETWORK_MEMBERSHIP_ROLE_PREFIX)
            ]

            group_changes = {
                "dropped_groups": [
                    g for g in local_kc_groups if g not in remote_groups
                ],
                "added_groups": [g for g in remote_groups if g not in local_kc_groups],
                "unchanged_groups": [
                    r
                    for r in local_groups
                    if r not in [g for g in local_kc_groups if g not in remote_groups]
                ],
            }

        return group_changes

    @staticmethod
    def create_new_user(result: APIResponse | Profile) -> User:
        """Create a new user.

        Raises:
            UserCreationFailed: If the payload cannot be converted into a
                local user.

        Returns:
            User: An invenio_accounts User object.
        """
        try:
            profile = (
                result.data[0].profile if isinstance(result, APIResponse) else result
            )
            timestamp = datetime.datetime.now(datetime.UTC)

            user_info = {
                "username": profile.username,
                "email": profile.email,
                "active": True,
                "confirmed_at": timestamp,
                "verified_at": timestamp,
            }
            user = invenio_oauthclient.oauth.register_user(
                send_register_msg=True, **user_info
            )
            return user
        except (TypeError, IndexError, AttributeError) as exc:
            raise UserCreationFailed(
                "CILogonHelpers.create_new_user received unprocessable data."
            ) from exc
