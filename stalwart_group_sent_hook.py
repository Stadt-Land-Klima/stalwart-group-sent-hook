#!/usr/bin/env python3
"""Copy authenticated group-address SMTP submissions to group Sent Items.

This is a Stalwart MTA DATA hook. It always returns ``accept`` to Stalwart;
the original SMTP submission must not fail merely because the secondary Sent
copy cannot be stored. Failures are logged for monitoring and remediation.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
import threading
import time
from email.utils import getaddresses
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


LOG = logging.getLogger("group-sent-hook")
MAX_REQUEST_BYTES = 120 * 1024 * 1024
CACHE_SECONDS = 300

def normalize_address(value: str) -> str:
    return value.strip().lower()


def required_environment(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"required environment variable {name} is not set")
    return value


def load_group_addresses() -> dict[str, tuple[str, ...]]:
    """Load primary local parts and their aliases from GROUP_SENT_GROUPS.

    The value is a JSON object, for example
    ``{"support": ["help", "contact"], "sales": []}``.
    Each primary local part is included automatically, so listing it again as
    an alias is harmless.
    """
    try:
        configured = json.loads(required_environment("GROUP_SENT_GROUPS"))
    except json.JSONDecodeError as error:
        raise RuntimeError("GROUP_SENT_GROUPS must be a JSON object") from error
    if not isinstance(configured, dict) or not configured:
        raise RuntimeError("GROUP_SENT_GROUPS must be a non-empty JSON object")

    groups: dict[str, tuple[str, ...]] = {}
    owners: dict[str, str] = {}
    for primary, aliases in configured.items():
        if (
            not isinstance(primary, str)
            or not primary.strip()
            or "@" in primary
            or any(character.isspace() for character in primary)
        ):
            raise RuntimeError("GROUP_SENT_GROUPS keys must be non-empty local parts")
        if not isinstance(aliases, list) or not all(isinstance(alias, str) for alias in aliases):
            raise RuntimeError("GROUP_SENT_GROUPS values must be arrays of local parts")
        local_parts = (primary, *aliases)
        if any(
            not part.strip() or "@" in part or any(character.isspace() for character in part)
            for part in local_parts
        ):
            raise RuntimeError("GROUP_SENT_GROUPS local parts must be non-empty and cannot contain @")
        for local_part in local_parts:
            normalized = normalize_address(local_part)
            previous_owner = owners.setdefault(normalized, primary)
            if previous_owner != primary:
                raise RuntimeError(
                    f"GROUP_SENT_GROUPS local part {local_part!r} belongs to both "
                    f"{previous_owner!r} and {primary!r}"
                )
        groups[primary] = tuple(local_parts)
    return groups


DOMAIN = required_environment("GROUP_SENT_DOMAIN")
GROUP_ADDRESSES = load_group_addresses()


def address(local_part: str) -> str:
    return f"{local_part}@{DOMAIN}"


ALIAS_TO_PRIMARY = {
    normalize_address(address(alias)): address(primary)
    for primary, aliases in GROUP_ADDRESSES.items()
    for alias in aliases
}


class StalwartClient:
    def __init__(self) -> None:
        self.admin_account_id = required_environment("STALWART_ADMIN_ACCOUNT_ID")
        self.jmap_url = os.environ.get("STALWART_JMAP_URL", "http://stalwart:8080/jmap/")
        self.upload_template = os.environ.get(
            "STALWART_UPLOAD_URL", "http://stalwart:8080/jmap/upload/{accountId}/"
        )
        credential = required_environment("STALWART_RECOVERY_ADMIN")
        self.authorization = "Basic " + base64.b64encode(credential.encode("utf-8")).decode("ascii")
        self._destinations: dict[str, tuple[str, str]] = {}
        self._principals: dict[str, set[str]] = {}
        self._cache_deadline = 0.0
        self._lock = threading.Lock()

    def request_json(self, url: str, body: bytes, content_type: str) -> dict[str, Any]:
        request = Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": self.authorization,
                "Content-Type": content_type,
                "Accept": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=10) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            detail = error.read(4096).decode("utf-8", errors="replace")
            raise RuntimeError(f"Stalwart HTTP {error.code}: {detail}") from error
        except URLError as error:
            raise RuntimeError(f"Stalwart connection failed: {error.reason}") from error

    def jmap(self, method_calls: list[list[Any]], using: list[str]) -> dict[str, Any]:
        body = json.dumps({"using": using, "methodCalls": method_calls}).encode("utf-8")
        return self.request_json(self.jmap_url, body, "application/json")

    def refresh_destinations(self) -> None:
        response = self.jmap(
            [
                [
                    "x:Account/query",
                    {"accountId": self.admin_account_id, "limit": 500},
                    "accounts-query",
                ],
                [
                    "x:Account/get",
                    {
                        "accountId": self.admin_account_id,
                        "#ids": {
                            "resultOf": "accounts-query",
                            "name": "x:Account/query",
                            "path": "/ids",
                        },
                    },
                    "accounts-get",
                ],
            ],
            ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        )
        accounts = response["methodResponses"][1][1]["list"]
        wanted = set(ALIAS_TO_PRIMARY.values())
        account_ids = {
            normalize_address(item["emailAddress"]): item["id"]
            for item in accounts
            if item.get("@type") == "Group" and item.get("emailAddress") in wanted
        }
        if set(account_ids) != {normalize_address(item) for item in wanted}:
            missing = sorted({normalize_address(item) for item in wanted} - set(account_ids))
            raise RuntimeError(f"Stalwart group account lookup incomplete: {', '.join(missing)}")

        principals: dict[str, set[str]] = {}
        for item in accounts:
            if item.get("@type") != "User":
                continue
            identifiers = [item.get("emailAddress"), item.get("name"), *(item.get("aliases") or [])]
            group_ids = {str(group_id) for group_id in (item.get("memberGroupIds") or [])}
            for identifier in identifiers:
                if isinstance(identifier, str) and identifier.strip():
                    principals[normalize_address(identifier)] = group_ids

        destinations: dict[str, tuple[str, str]] = {}
        for primary_address, account_id in account_ids.items():
            mailboxes = self.jmap(
                [["Mailbox/get", {"accountId": account_id}, "mailboxes"]],
                ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            )
            sent = next(
                (
                    mailbox["id"]
                    for mailbox in mailboxes["methodResponses"][0][1]["list"]
                    if mailbox.get("role") == "sent"
                ),
                None,
            )
            if sent is None:
                raise RuntimeError(f"Stalwart group {primary_address} has no Sent Items mailbox")
            destinations[primary_address] = (account_id, sent)

        self._destinations = destinations
        self._principals = principals
        self._cache_deadline = time.monotonic() + CACHE_SECONDS

    def destination_for(self, login: str, primary_address: str) -> tuple[str, str]:
        with self._lock:
            if time.monotonic() >= self._cache_deadline:
                self.refresh_destinations()
            destination = self._destinations[normalize_address(primary_address)]
            principal = self._principals.get(normalize_address(login))
            if principal is None:
                raise PermissionError(f"authenticated principal is not a Stalwart user: {login}")
            member_group_ids = principal
            if destination[0] not in member_group_ids:
                raise PermissionError(
                    f"authenticated principal is not a member of {primary_address}"
                )
            return destination

    def import_email(self, account_id: str, mailbox_id: str, raw_message: bytes) -> None:
        upload_url = self.upload_template.format(accountId=account_id)
        upload = self.request_json(upload_url, raw_message, "message/rfc822")
        blob_id = upload["blobId"]
        result = self.jmap(
            [
                [
                    "Email/import",
                    {
                        "accountId": account_id,
                        "emails": {
                            "copy": {
                                "blobId": blob_id,
                                "mailboxIds": {mailbox_id: True},
                                "keywords": {"$seen": True},
                            }
                        },
                    },
                    "import",
                ]
            ],
            ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        )
        payload = result["methodResponses"][0][1]
        if "copy" not in (payload.get("created") or {}):
            raise RuntimeError(f"Stalwart Email/import failed: {json.dumps(payload, ensure_ascii=False)}")


CLIENT = StalwartClient()
HOOK_TOKEN = required_environment("GROUP_SENT_HOOK_TOKEN")


def from_address(message: dict[str, Any]) -> str | None:
    values = [
        value
        for name, value in message.get("headers", [])
        if isinstance(name, str) and name.lower() == "from" and isinstance(value, str)
    ]
    parsed = [normalize_address(item) for _, item in getaddresses(values) if item]
    if len(parsed) != 1:
        return None
    return parsed[0]


def reconstruct_message(message: dict[str, Any], queue_id: str) -> bytes:
    rows = [*message.get("headers", []), *message.get("serverHeaders", [])]
    header_lines: list[bytes] = []
    for name, value in rows:
        if not isinstance(name, str) or not isinstance(value, str):
            raise ValueError("invalid MTA hook header")
        if "\r" in name or "\n" in name or ":" in name:
            raise ValueError("invalid MTA hook header name")
        # Stalwart preserves RFC header folding in values.  Unfold those values
        # before constructing a fresh RFC 5322 message; replacing every line
        # boundary with a space also prevents an injected value from creating a
        # second header.
        unfolded_value = " ".join(
            part.lstrip(" \t")
            for part in value.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        )
        header_lines.append(f"{name}: {unfolded_value}\r\n".encode("utf-8"))
    header_lines.append(f"X-Stalwart-Group-Sent-Copy: {queue_id}\r\n".encode("ascii"))
    contents = message.get("contents")
    if not isinstance(contents, str):
        raise ValueError("MTA hook message has no string contents")
    return b"".join(header_lines) + b"\r\n" + contents.encode("utf-8", errors="surrogatepass")


def handle_hook(payload: dict[str, Any]) -> None:
    context = payload.get("context") or {}
    if str(context.get("stage", "")).upper() != "DATA":
        return
    login = ((context.get("sasl") or {}).get("login") or "").strip()
    if not login:
        return

    message = payload.get("message") or {}
    header_from = from_address(message)
    if not header_from:
        return
    primary = ALIAS_TO_PRIMARY.get(header_from)
    if primary is None:
        return

    queue_id = str((context.get("queue") or {}).get("id") or "unknown")
    account_id, mailbox_id = CLIENT.destination_for(login, primary)
    CLIENT.import_email(account_id, mailbox_id, reconstruct_message(message, queue_id))
    LOG.info("stored group Sent copy queue=%s login=%s from=%s", queue_id, login, header_from)


class Handler(BaseHTTPRequestHandler):
    server_version = "StalwartGroupSentHook/1.0"

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def reply(self, status: HTTPStatus, body: dict[str, Any]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self.reply(HTTPStatus.OK, {"status": "ok"})
        else:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/mta-hook":
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        authorization = self.headers.get("Authorization", "")
        expected = f"Bearer {HOOK_TOKEN}"
        if not hmac.compare_digest(authorization, expected):
            self.reply(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("invalid request size")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("request must be a JSON object")
            handle_hook(payload)
        except Exception as error:  # fail open: never prevent SMTP delivery
            LOG.exception("group Sent copy failed: %s", error)
        self.reply(HTTPStatus.OK, {"action": "accept"})


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    host = os.environ.get("LISTEN_HOST", "0.0.0.0")
    port = int(os.environ.get("LISTEN_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), Handler)
    LOG.info("listening on %s:%s", host, port)
    server.serve_forever()


if __name__ == "__main__":
    main()
