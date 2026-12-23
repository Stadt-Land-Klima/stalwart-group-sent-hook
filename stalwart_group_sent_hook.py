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
RETRY_SECONDS = 60


def normalize_address(value: str) -> str:
    return value.strip().lower()


def required_environment(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"required environment variable {name} is not set")
    return value


def alias_entries(account: dict[str, Any]) -> list[Any]:
    """Return an account's aliases; Stalwart serialises them as {"0": {...}}."""
    aliases = account.get("aliases") or []
    return list(aliases.values()) if isinstance(aliases, dict) else list(aliases)


def alias_address(alias: Any, domains: dict[str, str]) -> str | None:
    """Turn one alias entry into a full address, or None if it is disabled/unusable."""
    if isinstance(alias, str):
        return normalize_address(alias) if "@" in alias else None
    if not isinstance(alias, dict) or alias.get("enable") is False:
        return None
    name = alias.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if "@" in name:
        return normalize_address(name)
    domain = domains.get(str(alias.get("domainId")))
    return normalize_address(f"{name}@{domain}") if domain else None


class GroupAccountSubmission(Exception):
    """The submission was made in a group account itself, not by a user over SMTP.

    Group accounts cannot log in to SMTP. Stalwart reports the account a JMAP
    EmailSubmission was made in as the SASL login, so a group address here means
    a member sent from the shared mailbox in a JMAP client (e.g. Bulwark). Such
    clients store their own Sent copy, so the hook must not add another one.
    """


class StalwartClient:
    def __init__(self) -> None:
        self.admin_account_id = required_environment("STALWART_ADMIN_ACCOUNT_ID")
        self.jmap_url = os.environ.get("STALWART_JMAP_URL", "http://stalwart:8080/jmap/")
        self.upload_template = os.environ.get(
            "STALWART_UPLOAD_URL", "http://stalwart:8080/jmap/upload/{accountId}/"
        )
        credential = required_environment("STALWART_RECOVERY_ADMIN")
        self.authorization = "Basic " + base64.b64encode(credential.encode("utf-8")).decode("ascii")
        self._destinations: dict[str, tuple[str, str, str]] = {}
        self._principals: dict[str, tuple[str, set[str]]] = {}
        self._summary: dict[str, str] = {}
        self._loaded = False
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
        """Rebuild the From-address map from Stalwart's group accounts and their aliases."""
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

        # Alias entries only carry a domainId; learn the domain names from the
        # accounts' primary addresses.
        domains: dict[str, str] = {}
        for item in accounts:
            email, domain_id = item.get("emailAddress"), item.get("domainId")
            if isinstance(email, str) and "@" in email and domain_id is not None:
                domains[str(domain_id)] = normalize_address(email.rsplit("@", 1)[1])

        principals: dict[str, tuple[str, set[str]]] = {}
        for item in accounts:
            if item.get("@type") != "User":
                continue
            identifiers = [
                item.get("emailAddress"),
                item.get("name"),
                *(alias_address(alias, domains) for alias in alias_entries(item)),
            ]
            group_ids = {str(group_id) for group_id in (item.get("memberGroupIds") or [])}
            for identifier in identifiers:
                if isinstance(identifier, str) and identifier.strip():
                    principals[normalize_address(identifier)] = (str(item["id"]), group_ids)

        groups = [
            item
            for item in accounts
            if item.get("@type") == "Group"
            and isinstance(item.get("emailAddress"), str)
            and "@" in item["emailAddress"]
        ]
        sent_mailboxes: dict[str, str] = {}
        if groups:
            mailboxes = self.jmap(
                [["Mailbox/get", {"accountId": str(item["id"])}, str(item["id"])] for item in groups],
                ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            )
            for method, result, call_id in mailboxes["methodResponses"]:
                if method != "Mailbox/get":
                    LOG.warning("Mailbox/get for group account %s failed: %s", call_id, result)
                    continue
                sent = next(
                    (mailbox["id"] for mailbox in result["list"] if mailbox.get("role") == "sent"),
                    None,
                )
                if sent is not None:
                    sent_mailboxes[call_id] = sent

        # From address -> (group account id, Sent mailbox id, group primary address)
        destinations: dict[str, tuple[str, str, str]] = {}
        owners: dict[str, str] = {}
        conflicts: set[str] = set()
        for item in groups:
            account_id = str(item["id"])
            primary = normalize_address(item["emailAddress"])
            sent = sent_mailboxes.get(account_id)
            if sent is None:
                LOG.warning("Stalwart group %s has no Sent Items mailbox; skipping it", primary)
                continue
            addresses = {primary}
            for alias in alias_entries(item):
                alias_addr = alias_address(alias, domains)
                if alias_addr is None:
                    if not (isinstance(alias, dict) and alias.get("enable") is False):
                        LOG.warning("ignoring unusable alias %r of group %s", alias, primary)
                    continue
                addresses.add(alias_addr)
            for addr in addresses:
                if owners.setdefault(addr, primary) != primary:
                    conflicts.add(addr)
                destinations[addr] = (account_id, sent, primary)
        for addr in sorted(conflicts):
            LOG.warning("address %s belongs to more than one group; ignoring it", addr)
            destinations.pop(addr, None)

        summary = {
            addr: destination[2] for addr, destination in destinations.items()
        }
        if summary != self._summary:
            by_group: dict[str, list[str]] = {}
            for addr, primary in sorted(summary.items()):
                by_group.setdefault(primary, []).append(addr)
            LOG.info(
                "group addresses: %s",
                "; ".join(f"{primary} <- {', '.join(addrs)}" for primary, addrs in sorted(by_group.items())),
            )
            self._summary = summary

        self._destinations = destinations
        self._principals = principals
        self._loaded = True
        self._cache_deadline = time.monotonic() + CACHE_SECONDS

    def _ensure_fresh(self) -> None:
        if time.monotonic() < self._cache_deadline:
            return
        try:
            self.refresh_destinations()
        except Exception:
            if not self._loaded:
                raise
            # Keep serving the last good group list while Stalwart is unavailable.
            self._cache_deadline = time.monotonic() + RETRY_SECONDS
            LOG.exception("Stalwart account refresh failed; keeping the previous group list")

    def refresh(self) -> None:
        with self._lock:
            self.refresh_destinations()

    def destination_for(self, login: str, header_from: str) -> tuple[str, str, str] | None:
        """Return the group Sent destination for header_from, or None if it is no group address."""
        with self._lock:
            self._ensure_fresh()
            destination = self._destinations.get(normalize_address(header_from))
            if destination is None:
                return None
            principal = self._principals.get(normalize_address(login))
            if principal is None:
                if normalize_address(login) in self._destinations:
                    raise GroupAccountSubmission(login)
                raise PermissionError(f"authenticated principal is not a Stalwart user: {login}")
            principal_id, member_group_ids = principal
            if principal_id != destination[0] and destination[0] not in member_group_ids:
                raise PermissionError(
                    f"authenticated principal {login} is not a member of {destination[2]}"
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
    queue_id = str((context.get("queue") or {}).get("id") or "unknown")
    try:
        destination = CLIENT.destination_for(login, header_from)
    except GroupAccountSubmission:
        LOG.info(
            "skipped queue=%s login=%s from=%s: JMAP submission from the group account, "
            "the client stores its own Sent copy",
            queue_id,
            login,
            header_from,
        )
        return
    if destination is None:
        return

    account_id, mailbox_id, _primary = destination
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
    try:
        CLIENT.refresh()
    except Exception:  # Stalwart may still be starting; the first hook call retries
        LOG.exception("initial Stalwart account lookup failed")
    server = ThreadingHTTPServer((host, port), Handler)
    LOG.info("listening on %s:%s", host, port)
    server.serve_forever()


if __name__ == "__main__":
    main()
