"""Connection and identity selection rules."""

from __future__ import annotations

import re
from typing import cast

from .errors import AmbiguousConnectionError, ConnectionNotFoundError, SelectionError
from .xpipe import (
    WireRecord,
    XPipeAdapter,
    connection_config,
    connection_type,
    decode_json,
    display_path,
    info_one,
    query_all,
    store_id,
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def exportable(info: WireRecord) -> bool:
    cfg = connection_config(info)
    return info.get("type") in {"ssh", "sshConfigHost"} or cfg.get("type") in {
        "ssh",
        "sshConfigHost",
    }


def is_vnc_type(kind: str) -> bool:
    return kind.casefold().startswith("vnc")


def is_sftp_type(kind: str) -> bool:
    return "sftp" in kind.casefold()


def discoverable(info: WireRecord) -> bool:
    """Connections shown by --list: exportable SSH plus VNC/SFTP entries.

    Discovery is deliberately credential-blind: listing reads only name, type,
    host, and port, so a VNC identity password (or any other secret) in the
    store config is never touched, let alone printed.
    """
    if exportable(info):
        return True
    kind = connection_type(info)
    return is_vnc_type(kind) or is_sftp_type(kind)


def unsupported_type_message(info: WireRecord) -> str:
    """Explain why a discovered connection cannot become an SSH/SFTP command."""
    name = display_path(info) or store_id(info) or "connection"
    kind = connection_type(info) or "unknown"
    if is_vnc_type(kind):
        return (
            f"{name!r} is a VNC connection ({kind}): graphical access with no shell, "
            "so no SSH or SFTP command can be generated for it. It appears in --list "
            "for discovery only; no credentials are read or exported."
        )
    if is_sftp_type(kind):
        # TODO(xpipe-25): the standalone SFTP store schema is unverified (no
        # specimen in a live vault yet), so such entries stay discovery-only
        # until their shape is known; --sftp on the parent SSH connection is
        # the supported path in the meantime.
        return (
            f"{name!r} is an SFTP entry ({kind}): generate SFTP commands from SSH "
            "connections with --sftp. Standalone SFTP entries are listed for "
            "discovery only; no credentials are read or exported."
        )
    return f"{name!r} is type {kind!r}, not an exportable SSH connection"


GLOB_CHARACTERS = "*?[]\\"


def store_filter(pattern: str) -> str:
    """Turn a user-supplied name or glob into a daemon-side store filter.

    A plain name becomes a substring glob so the daemon can discard unrelated
    stores before their details are fetched. A value that already contains
    glob syntax is trusted as written, and matched locally afterwards.
    """
    if any(char in pattern for char in GLOB_CHARACTERS):
        return pattern
    stripped = pattern.strip("/")
    return f"**{stripped}**" if stripped else "**"


def exportable_connections(client: object, *, name_pattern: str = "**") -> list[WireRecord]:
    # Filter at the daemon before fetching detailed records for unrelated stores.
    return [
        info for info in query_all(client, types="ssh*", stores=name_pattern) if exportable(info)
    ]


#: Daemon-side type globs covering everything --list is allowed to show. The
#: daemon has no alternation syntax, so discovery is one filtered query per
#: family, merged and de-duplicated locally.
DISCOVERY_TYPE_PATTERNS = ("ssh*", "vnc*", "*sftp*")


def discoverable_connections(client: object, *, name_pattern: str = "**") -> list[WireRecord]:
    seen: set[str] = set()
    merged: list[WireRecord] = []
    for pattern in DISCOVERY_TYPE_PATTERNS:
        for info in query_all(client, types=pattern, stores=name_pattern):
            if not discoverable(info):
                continue
            ref = store_id(info)
            if ref:
                if ref in seen:
                    continue
                seen.add(ref)
            merged.append(info)
    return merged


def choose_connection(client: object, selector: str) -> WireRecord:
    if UUID_RE.fullmatch(selector):
        info = info_one(client, selector)
        if not exportable(info):
            raise SelectionError(unsupported_type_message(info))
        return info

    needle = selector.casefold().strip("/")
    name_pattern = store_filter(selector)
    infos = discoverable_connections(client, name_pattern=name_pattern)
    ranked = rank_connections(infos, needle)
    if not ranked and name_pattern != "**":
        # Keep local substring matching authoritative if an older API differs on globs.
        ranked = rank_connections(discoverable_connections(client), needle)

    if not ranked:
        raise ConnectionNotFoundError(
            f"No SSH connection matched {selector!r}. Use --list to see names."
        )
    best_rank = min(rank for rank, _ in ranked)
    matches = [info for rank, info in ranked if rank == best_rank]
    exportable_matches = [info for info in matches if exportable(info)]
    if len(matches) > 1 and len(exportable_matches) == 1:
        # Discovery-only entries (VNC/SFTP) must not turn a previously unique
        # SSH match ambiguous: at equal rank the exportable entry wins, which
        # is also what selection returned before discovery covered them.
        return exportable_matches[0]
    if len(matches) > 1:
        shown = "\n  ".join(
            f"{display_path(info)}  [{store_id(info) or 'missing ID'}]" for info in matches[:20]
        )
        suffix = f"\n  ... and {len(matches) - 20} more" if len(matches) > 20 else ""
        raise AmbiguousConnectionError(
            "Connection name is ambiguous. Use a full path or UUID "
            f"({len(matches)} matches):\n  {shown}{suffix}",
            [{"name": display_path(info), "id": store_id(info)} for info in matches],
        )
    chosen = matches[0]
    if not exportable(chosen):
        # Matched a VNC/SFTP entry: say so plainly instead of the misleading
        # "not found" an SSH-only search would produce.
        raise SelectionError(unsupported_type_message(chosen))
    return chosen


def rank_connections(infos: list[WireRecord], needle: str) -> list[tuple[int, WireRecord]]:
    ranked: list[tuple[int, WireRecord]] = []
    for info in infos:
        path = display_path(info).strip("/")
        folded = path.casefold()
        leaf = folded.rsplit("/", 1)[-1]
        if folded == needle:
            rank = 0
        elif leaf == needle:
            rank = 1
        elif needle in folded:
            rank = 2
        else:
            continue
        ranked.append((rank, info))

    return ranked


def find_identity_store(value: object, *, max_depth: int = 6) -> dict[str, object] | None:
    """Find a known identity store while bounding compatibility fallback traversal."""
    seen: set[int] = set()

    def walk(current: object, depth: int) -> dict[str, object] | None:
        if depth > max_depth or id(current) in seen:
            return None
        if isinstance(current, dict):
            seen.add(id(current))
            if "username" in current and (
                "sshIdentity" in current
                or "password" in current
                or str(current.get("type", "")).casefold().endswith("identity")
            ):
                return cast(dict[str, object], current)
            for child in current.values():
                found = walk(child, depth + 1)
                if found:
                    return found
        elif isinstance(current, list):
            seen.add(id(current))
            for child in current:
                found = walk(child, depth + 1)
                if found:
                    return found
        return None

    return walk(value, 0)


def resolve_identity(
    client: object,
    identity: object,
    warnings: list[str],
) -> dict[str, object] | None:
    if not isinstance(identity, dict):
        return None
    kind = identity.get("type")
    if kind == "inPlace":
        return find_identity_store(identity.get("identityStore"))
    if kind == "ref" and isinstance(identity.get("ref"), str):
        identity_info = info_one(client, identity["ref"])
        store = find_identity_store(connection_config(identity_info))
        if not store:
            warnings.append(
                f"Could not understand the identity schema for {display_path(identity_info)}."
            )
        return store
    return find_identity_store(identity)


def decode_identity_data(
    client: object,
    value: object,
    warnings: list[str],
) -> object:
    """Recognize documented v24 descriptors before decrypting v23 envelopes.

    A failed decryption is raised, not warned about: silently exporting a
    command without its key material would leave the user with a password
    prompt that XPipe actually knows how to answer.
    """
    direct_types = {"none", "file", "agent", "passwordmanageragent"}
    encrypted_keys = {"secrets", "encryptedValue", "encryptedToken"}
    if isinstance(value, dict):
        descriptor_type = value.get("type")
        if isinstance(descriptor_type, str) and descriptor_type.casefold() in direct_types:
            return value
        if isinstance(descriptor_type, str) and not encrypted_keys.intersection(value):
            warnings.append(f"Unsupported XPipe SSH identity type {descriptor_type!r}.")
            return None
    if not value:
        return None
    return decode_json(XPipeAdapter(client).decrypt(value))
