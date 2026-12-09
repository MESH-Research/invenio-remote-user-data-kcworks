# Part of invenio-remote-user-data-kcworks
# Copyright (C) 2023-2026, MESH Research
#
# invenio-remote-user-data-kcworks is free software; you can redistribute
# and/or modify it
# under the terms of the MIT License; see LICENSE file for more details.

"""`user-data users` subgroup for managing user accounts.

- bulk ingestion from JSONL or CSV `ingest-profiles-dump`

Long-running commands (`ingest-profiles-dump`) accept `--background`
to `.delay()` the corresponding Celery task and return immediately
with the task id; without the flag, the work runs synchronously inside
the CLI process.
"""

import re
from collections.abc import Mapping
from pprint import pprint
from typing import Any

import click
from flask.cli import with_appcontext
from invenio_access.permissions import system_identity
from invenio_accounts.proxies import current_datastore
from invenio_oauthclient.models import UserIdentity
from invenio_users_resources.proxies import current_users_service

from ..proxies import (
    current_remote_user_data_service as user_data_service,
)
from ..services.user_profile import UserProfileService
from ..tasks import (
    _pace_ingest_rows,
    do_ingest_profiles_dump,
    do_user_created,
    sync_user_to_names,
)
from ..utils.profile_field_filter import (
    ALLOWED_ONLY_FIELDS,
    local_field_is_empty,
    validate_only_field,
)


@click.group(name="users")
def users_cli():
    """Bulk user provisioning and re-pull from the Profiles API."""


@users_cli.command("name-parts")
@click.argument("user_id", type=str)
@click.option("-g", "--given", type=str, required=False)
@click.option("-f", "--family", type=str, required=False)
@click.option(
    "-m",
    "--middle",
    type=str,
    required=False,
    help="One or more middle names, separated by spaces.",
)
@click.option(
    "-s",
    "--suffix",
    type=str,
    required=False,
    help=(
        "A suffix that follows the last name (e.g. 'Jr., III'). "
        "This is moved behind the first name when names are listed "
        "with the last name first."
    ),
)
@click.option(
    "-r",
    "--family-prefix",
    type=str,
    required=False,
    help=(
        "A prefix introducing the family name (like 'van der', 'de la', 'de', "
        "'von', etc.) that is not kept in front of the family name for "
        "alphabetical sorting"
    ),
)
@click.option(
    "-x",
    "--family-prefix-fixed",
    type=str,
    required=False,
    help=(
        "A prefix introducing the family name (like 'van der', 'de la', 'de', "
        "'von', etc.) that is kept in front of the family name for alphabetical "
        "sorting"
    ),
)
@click.option(
    "-u",
    "--spousal",
    type=str,
    required=False,
    help=(
        "A spousal family name that is kept in front of the family name for "
        "alphabetical sorting (e.g. 'Garcia' + 'Martinez' -> 'Garcia Martinez')"
    ),
)
@click.option("-p", "--parental", type=str, required=False)
@click.option(
    "-n",
    "--undivided",
    type=str,
    required=False,
    help=(
        "A name string that should not be divided into parts, "
        "but should be kept the same in any alphabetical list."
    ),
)
@click.option("-k", "--nickname", type=str, required=False)
@with_appcontext
def name_parts(
    user_id,
    given,
    family,
    middle,
    suffix,
    family_prefix,
    family_prefix_fixed,
    spousal,
    parental,
    undivided,
    nickname,
) -> None:
    """Update or read local name parts for a user.

    After a successful update, queues `sync_user_to_names` so the Names
    vocabulary entry reflects the new local split.
    """
    parts = {
        "given": given,
        "family": family,
        "middle": middle,
        "suffix": suffix,
        "family_prefix": family_prefix,
        "family_prefix_fixed": family_prefix_fixed,
        "spousal": spousal,
        "parental": parental,
        "undivided": undivided,
        "nickname": nickname,
    }
    if not any(parts.values()):
        click.echo(f"Reading current local name parts for user {user_id}.")
        try:
            current = UserProfileService.read_local_name_parts(user_id)
            click.echo("Current name parts:")
            pprint(current)
        except (KeyError, ValueError):
            click.echo(f"No local name parts found for user {user_id}.")
        return

    click.echo(f"Updating name parts for user {user_id}")
    new_user = UserProfileService.update_local_name_parts(
        user_id, {k: v for k, v in parts.items() if v is not None}
    )
    pprint(new_user.user_profile)
    click.echo("Updated name parts:")
    pprint(new_user.user_profile["name_parts_local"])
    async_result = sync_user_to_names.delay(int(user_id))
    click.echo(
        f"Queued Names vocabulary sync for user {user_id} (task {async_result.id})."
    )


@users_cli.command("backfill-display-names")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Report what would change without writing.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Recompute and overwrite existing non-empty display_name values.",
)
@click.option(
    "--limit",
    type=int,
    default=None,
    help="Stop after updating this many user profiles.",
)
@click.option(
    "--sync-names",
    is_flag=True,
    default=False,
    help=(
        "After each profile update, upsert the user's Names vocabulary "
        "entry so props.display_name matches. For a full Names resync "
        "without profile writes, use `invenio user-data names sync-now --all`."
    ),
)
@with_appcontext
def backfill_display_names(
    dry_run: bool,
    force: bool,
    limit: int | None,
    sync_names: bool,
) -> None:
    """Backfill persisted `user_profile.display_name` from name parts.

    Does not rewrite creatibutor strings on existing records (use
    `user-data records backfill-creatibutor-names` for that).
    """
    stats = UserProfileService.backfill_display_names(
        dry_run=dry_run,
        force=force,
        limit=limit,
        sync_names=sync_names and not dry_run,
    )
    mode = "dry-run" if dry_run else "applied"
    click.echo(
        f"Done ({mode}). "
        f"users_scanned={stats['users_scanned']}  "
        f"updated={stats['updated']}  "
        f"skipped_has_display={stats['skipped_has_display']}  "
        f"skipped_no_parts={stats['skipped_no_parts']}  "
        f"unchanged={stats['unchanged']}  "
        f"names_synced={stats['names_synced']}  "
        f"names_errors={stats['names_errors']}  "
        f"errors={stats['errors']}"
    )


def _classify_update_result(
    label: Any,
    update_result: tuple[Any, ...] | None,
    *,
    successes: list,
    unchanged: list,
    failures: list,
    not_found_remote: list,
    timed_out: list,
    invalid_responses: list,
) -> None:
    """Append `label` to the matching summary bucket for an update result."""
    if not update_result:
        print(f"Failed to update {label}")
        failures.append(label)
        return

    user_changes = update_result[1]
    group_changes = update_result[3] if len(update_result) > 3 else {}
    if isinstance(user_changes, Mapping) and user_changes.get("error") == "not_found":
        not_found_remote.append(label)
        return
    if isinstance(user_changes, Mapping) and user_changes.get("error") == "timeout":
        print(f"Timeout updating {label}")
        timed_out.append(label)
        return
    if (
        isinstance(user_changes, Mapping)
        and user_changes.get("error") == "invalid_response"
    ):
        print(f"Invalid response updating {label}")
        invalid_responses.append(label)
        return

    no_user_changes = isinstance(user_changes, Mapping) and len(user_changes) == 0
    added_groups = []
    dropped_groups = []
    if isinstance(group_changes, Mapping):
        added_groups = group_changes.get("added_groups") or []
        dropped_groups = group_changes.get("dropped_groups") or []
    if no_user_changes and not added_groups and not dropped_groups:
        print(f"No updates necessary for {label}")
        unchanged.append(label)
        return

    print(f"Updated user {label}")
    pprint(update_result)
    successes.append(label)


@users_cli.command(name="update")
@click.argument("ids", nargs=-1)
@click.option(
    "-g",
    "--groups",
    is_flag=True,
    default=False,
    help=(
        "If true, update groups rather than users. The provided "
        "IDs should be group IDs. (Not yet implemented)"
    ),
)
@click.option(
    "-s",
    "--source",
    default="knowledgeCommons",
    help=(
        "Remote source name. Should be the same as the OAuth/SAML IDP listed in "
        "the UserIdentity table."
    ),
)
@click.option(
    "-e",
    "--by-email",
    is_flag=True,
    default=False,
    help=(
        "Update by email address. If true, the provided ID(s) should be "
        "email addresses."
    ),
)
@click.option(
    "-n",
    "--by-username",
    is_flag=True,
    default=False,
    help=(
        "Treat each ID as a KC username. Refreshes an existing KCWorks "
        "account, or creates one from Profiles when none exists."
    ),
)
@click.option(
    "--rate-per-second",
    type=click.FloatRange(0),
    default=2,
    show_default=True,
    help=(
        "Maximum Profiles fetches / sync attempts per second. `0` disables "
        "pacing. Fractional values allowed (e.g. `0.5` = one user every 2s). "
        "Skips from `--only-if-empty` do not consume a slot."
    ),
)
@click.option(
    "--only-field",
    type=click.Choice(sorted(ALLOWED_ONLY_FIELDS), case_sensitive=True),
    default=None,
    help=(
        "Apply the full Profiles sync only when this field differs from the "
        "remote value. If it is unchanged, skip the write."
    ),
)
@click.option(
    "--only-if-empty",
    is_flag=True,
    default=False,
    help=(
        "With `--only-field`, skip the Profiles fetch when the local field is "
        "already non-empty. Requires `--only-field`."
    ),
)
@click.option(
    "--limit",
    type=int,
    default=None,
    help=(
        "Stop after this many Profiles sync attempts (users not skipped by "
        "`--only-if-empty`). Default: no limit."
    ),
)
@with_appcontext
def update_user_data(
    ids: list,
    groups: bool,
    source: str,
    by_email: bool,
    by_username: bool,
    rate_per_second: float,
    only_field: str | None,
    only_if_empty: bool,
    limit: int | None,
):
    """Update user or group metadata from the remote data service.

    If IDS are not specified, all records (either users or groups)
    will be updated from the specified remote service.

    IDS can be a list of user or group IDs, or a range of IDs
    separated by a hyphen, e.g. 1-10.

    Parameters:

    ids (list): List of user or group IDs, or ranges of IDs.
    groups (bool): Flag to indicate if groups should be updated.
    source (str): The source of the remote data service. This should
        match the SAML IDP listed in the UserIdentity table.
    by_email (bool): Flag to update by email. If true, the ID(s) should
        be one or more email addresses.
    by_username (bool): Flag to sync by KC username. If true, each ID
        is a KC username. An existing KCWorks account is refreshed from
        Profiles. If none exists, one is created. Profiles status
        callbacks are not sent.
    rate_per_second (float): Cap on sync attempts per second (`0` = unlimited).
    only_field (str | None): Optional syncable field gate.
    only_if_empty (bool): Skip Profiles fetch when local `only_field` is set.
    limit (int | None): Max sync attempts before stopping.

    Raises:
        click.UsageError: When `--only-if-empty` is set without `--only-field`,
            when `--limit` is less than 1, or when field filters are combined
            with `--groups`.
    """
    if only_if_empty and not only_field:
        raise click.UsageError("--only-if-empty requires --only-field")
    if only_field is not None:
        only_field = validate_only_field(only_field)
    if limit is not None and limit < 1:
        raise click.UsageError("--limit must be >= 1")
    if groups and (only_field or only_if_empty):
        raise click.UsageError("--only-field / --only-if-empty apply only to users")

    print(
        f"Updating {'all ' if len(ids) == 0 else ''}"
        f"{'users' if not groups else 'groups'} "
        f"{','.join(str(i) for i in ids)}"
    )
    counter = 0
    attempts = 0
    successes = []
    created = []
    unchanged = []
    skipped_has_field = []
    failures = []
    not_found_remote = []
    not_found_local = []
    timed_out = []
    invalid_responses = []

    idp = source
    sources = ["cilogon", source]
    last_row_started_at: float | None = None

    def _pace() -> None:
        nonlocal last_row_started_at
        last_row_started_at = _pace_ingest_rows(
            last_row_started_at=last_row_started_at,
            rate_per_second=rate_per_second,
        )

    def _under_limit() -> bool:
        return limit is None or attempts < limit

    expanded_ids = []
    for i in ids:
        # KC usernames are literal. A value like "10-12" is not an id range.
        if not by_username and re.match(r"\d+-\d+", str(i)):
            start, end = str(i).split("-")
            for j in range(int(start), int(end) + 1):
                expanded_ids.append(j)
        else:
            expanded_ids.append(i)
    ids = sorted(list(set(expanded_ids)), key=lambda x: str(x))

    if len(ids) > 0:
        if not groups:
            for i in ids:
                if not _under_limit():
                    break
                counter += 1
                if by_username:
                    kc_username = str(i).strip()
                    if not kc_username:
                        print(f"Could not sync {i!r}: empty KC username.")
                        not_found_remote.append(i)
                        continue
                    try:
                        prior = user_data_service.find_local_user_by_kc_username(
                            kc_username
                        )
                        if (
                            prior is not None
                            and only_if_empty
                            and only_field
                            and not local_field_is_empty(prior, only_field)
                        ):
                            print(
                                f"Skipping {kc_username}: local {only_field} "
                                "already set"
                            )
                            skipped_has_field.append(kc_username)
                            continue

                        if prior is not None and only_field:
                            _pace()
                            attempts += 1
                            update_result = user_data_service.update_user_from_remote(
                                system_identity,
                                prior.id,
                                idp,
                                kc_username=kc_username,
                                only_field=only_field,
                                only_if_empty=False,
                            )
                            _classify_update_result(
                                kc_username,
                                update_result,
                                successes=successes,
                                unchanged=unchanged,
                                failures=failures,
                                not_found_remote=not_found_remote,
                                timed_out=timed_out,
                                invalid_responses=invalid_responses,
                            )
                            continue

                        _pace()
                        attempts += 1
                        result = do_user_created(
                            idp,
                            kc_username=kc_username,
                            resolve_sub_from_username=True,
                            update_existing=True,
                            send_status_callback=False,
                            run_synchronously=True,
                        )
                    except Exception as exc:
                        print(f"Failed to sync {kc_username}: {exc}")
                        failures.append(kc_username)
                        continue

                    if isinstance(result, int):
                        if prior is not None:
                            print(f"Updated KCWorks user {result} for {kc_username}")
                            successes.append(kc_username)
                        else:
                            print(f"Created KCWorks user {result} for {kc_username}")
                            created.append(kc_username)
                    elif isinstance(result, dict) and result.get("status") == "timeout":
                        print(f"Timed out syncing {kc_username}")
                        timed_out.append(kc_username)
                    else:
                        print(
                            f"Could not sync {kc_username}: no Profiles profile, "
                            "or the KCWorks account could not be created."
                        )
                        not_found_remote.append(kc_username)
                    continue

                user_ident = None
                local_user = None
                if by_email:
                    local_user = current_datastore.get_user_by_email(i)
                    if local_user is None:
                        print(f"No local user found for email {i}")
                        not_found_local.append(i)
                        continue
                    for method in sources:
                        user_ident = UserIdentity.query.filter_by(
                            id_user=local_user.id, method=method
                        ).one_or_none()
                        if user_ident:
                            break
                else:
                    for method in sources:
                        user_ident = UserIdentity.query.filter_by(
                            id_user=int(i), method=method
                        ).one_or_none()
                        if user_ident:
                            break
                    if user_ident is not None:
                        local_user = current_datastore.get_user_by_id(
                            user_ident.id_user
                        )

                if not user_ident or local_user is None:
                    print(f"No remote registration found for {i}")
                    not_found_local.append(i)
                    continue

                if (
                    only_if_empty
                    and only_field
                    and not local_field_is_empty(local_user, only_field)
                ):
                    print(f"Skipping {i}: local {only_field} already set")
                    skipped_has_field.append(i)
                    continue

                _pace()
                attempts += 1
                update_result = user_data_service.update_user_from_remote(
                    system_identity,
                    user_ident.id_user,
                    idp,
                    user_ident.id,
                    only_field=only_field,
                    only_if_empty=False,
                )
                _classify_update_result(
                    i,
                    update_result,
                    successes=successes,
                    unchanged=unchanged,
                    failures=failures,
                    not_found_remote=not_found_remote,
                    timed_out=timed_out,
                    invalid_responses=invalid_responses,
                )
    else:
        users = current_users_service.scan(identity=system_identity)
        for u in users.hits:
            if not _under_limit():
                break
            counter += 1

            user_ident = None
            for method in sources:
                user_ident = UserIdentity.query.filter_by(
                    id_user=u.id, method=method
                ).one_or_none()
                if user_ident:
                    break

            if not user_ident:
                print(f"No remote registration found for {u.id}")
                not_found_local.append(u.id)
                continue

            local_user = current_datastore.get_user_by_id(user_ident.id_user)
            if local_user is None:
                print(f"No local user found for {u.id}")
                not_found_local.append(u.id)
                continue

            if (
                only_if_empty
                and only_field
                and not local_field_is_empty(local_user, only_field)
            ):
                print(f"Skipping {u.id}: local {only_field} already set")
                skipped_has_field.append(u.id)
                continue

            try:
                _pace()
                attempts += 1
                update_result = user_data_service.update_user_from_remote(
                    system_identity,
                    user_ident.id_user,
                    idp,
                    user_ident.id,
                    only_field=only_field,
                    only_if_empty=False,
                )
                _classify_update_result(
                    u.id,
                    update_result,
                    successes=successes,
                    unchanged=unchanged,
                    failures=failures,
                    not_found_remote=not_found_remote,
                    timed_out=timed_out,
                    invalid_responses=invalid_responses,
                )
            except Exception as exc:
                print(f"Failed to update {u.id}: {exc}")
                failures.append(u.id)
    print(f"All done updating {counter} {'users' if not groups else 'groups'}")
    print(f"Profiles sync attempts: {attempts}")
    if len(created):
        print(f"Created {len(created)} KCWorks accounts: {created}")
    if len(successes):
        print(f"Successfully updated {len(successes)} records.")
    if len(skipped_has_field):
        print(
            f"Skipped {len(skipped_has_field)} records with local "
            f"{only_field} already set: {skipped_has_field}"
        )
    if len(unchanged):
        print(f"No updates necessary for {len(unchanged)} records: {unchanged}")
    if len(not_found_local):
        print(
            f"No remote registration found in Invenio for "
            f"{len(not_found_local)} records: {not_found_local}"
        )
    if len(not_found_remote):
        print(
            f"No user found on remote service for {len(not_found_remote)} "
            f"records: {not_found_remote}"
        )
    if len(timed_out):
        print(f"Timeouts occurred for {len(timed_out)} records: {timed_out}")
    if len(invalid_responses):
        print(
            f"Invalid responses returned for "
            f"{len(invalid_responses)} records: "
            f"{invalid_responses}"
        )
    if len(failures):
        print(f"{len(failures)} updates failed for the following records: {failures}")


@users_cli.command(name="ingest-profiles-dump")
@click.argument("filepath", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["auto", "jsonl", "usernames"], case_sensitive=False),
    default="auto",
    show_default=True,
    help=(
        "Input format. `jsonl` = one Profiles API response per line "
        "(no API I/O); `usernames` = one KC username per line (live "
        "API fetch per row). `auto` sniffs the first non-blank line."
    ),
)
@click.option(
    "-s",
    "--source",
    default="knowledgeCommons",
    show_default=True,
    help="IDP key passed to the underlying do_user_created task.",
)
@click.option(
    "--limit",
    type=int,
    default=None,
    help="Maximum number of dump rows to process. Default: all.",
)
@click.option(
    "--background",
    is_flag=True,
    default=False,
    help=(
        "Queue the ingest as a Celery task and return immediately with "
        "the task id, instead of running synchronously in the CLI."
    ),
)
@click.option(
    "--rate-per-second",
    type=click.FloatRange(0),
    default=2,
    show_default=True,
    help=(
        "Maximum users per second for `usernames` ingest (live Profiles "
        "API). `0` disables pacing. Fractional values allowed (e.g. "
        "`0.5` = one user every 2s). Ignored for `jsonl` (no API I/O)."
    ),
)
@click.option(
    "--offset",
    type=click.IntRange(1),
    default=1,
    show_default=True,
    help=(
        "Start importing records at this line number in the source "
        "document. (`1` is the first document line.)"
    ),
)
@with_appcontext
def ingest_profiles_dump_cmd(
    filepath: str,
    fmt: str,
    source: str,
    limit: int | None,
    background: bool,
    rate_per_second: float,
    offset: int,
):
    r"""Bulk-create / update local users from a Profiles JSONL dump or username CSV.

    Two input shapes are accepted:

    \b
    - `jsonl` — each line is one Profiles API response (no API I/O).
    - `usernames` — one KC username per line (live API fetch per row;
      lazy provisioning fallback gives create-or-update semantics).

    Without `--background`, the work runs synchronously inside the CLI
    process and the final stats dict is printed on completion. With
    `--background`, the same logic is enqueued as a single long-running
    Celery task and the task id is printed immediately.
    """
    if background:
        async_result = do_ingest_profiles_dump.delay(
            filepath,
            fmt=fmt,
            source=source,
            limit=limit,
            rate_per_second=rate_per_second,
            offset=offset,
        )
        click.echo(f"Queued ingest task: {async_result.id}")
        return
    stats = do_ingest_profiles_dump(
        filepath,
        fmt=fmt,
        source=source,
        limit=limit,
        rate_per_second=rate_per_second,
        offset=offset,
    )
    click.echo(
        f"Done. rows_seen={stats['rows_seen']}  processed={stats['processed']}  "
        f"skipped={stats['skipped']}  errors={stats['errors']}"
    )


if __name__ == "__main__":
    users_cli()
