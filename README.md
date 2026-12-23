# Stalwart group Sent Items hook

This small HTTP service is a [Stalwart](https://stalw.art/) MTA `DATA` hook. When an authenticated user submits a message whose `From` address is a Stalwart group address or one of its aliases, it imports a copy into that group's Sent Items mailbox.

The SMTP transaction always succeeds even if the copy cannot be stored. Failures are written to the hook container log, so monitor that log.

## Requirements

- A running Stalwart server with JMAP enabled.
- Group accounts with a mailbox whose role is `sent`.
- A Stalwart administrator/service credential permitted to query accounts, retrieve mailboxes, upload blobs, and import email. The hook reads every account to find groups, their aliases and members, so a restricted credential needs the corresponding Account query/get and JMAP mailbox-get, blob-upload, and email-import permissions.
- Docker and Docker Compose, or another way to run the included Docker image.

## Configure and run

1. Copy the example configuration and set the required values.

   ```sh
   cd stalwart-group-sent-hook
   cp .env.example .env
   openssl rand -hex 32
   ```

   Put the random value in `GROUP_SENT_HOOK_TOKEN`. `STALWART_ADMIN_ACCOUNT_ID` is the account ID used for Stalwart's `x:Account/query` call; it is not necessarily the administrator's email address.

2. There is no group list to maintain. Every 5 minutes, the hook reads all Stalwart group accounts (`x:Account/get`). Each group's primary address and enabled aliases become accepted `From` addresses for that group's Sent Items. A new group or alias, for example one synced from LDAP, is picked up at the next refresh. When the list changes, the hook logs the new one as `group addresses: ...`.

   Messages sent as `support@example.org` or as one of its aliases, such as `help@example.org`, are copied to `support@example.org`'s Sent Items. The submitting user must be a member of the target group. [Group accounts cannot authenticate to Stalwart mail protocols; members access the group mailbox as a shared folder.](https://www.stalw.art/docs/auth/principals/group/) The hook skips a group that has no `sent` mailbox, and ignores an address that belongs to more than one group. Both cases are logged. If the reported login is a group address itself, the message was sent through JMAP from the shared mailbox (for example in Bulwark). That client already stores the Sent copy, so the hook skips the message and logs `skipped ... JMAP submission from the group account`. If Stalwart can't be reached during a refresh, the hook keeps the last list it read and tries again after 60 seconds.

3. Set `STALWART_DOCKER_NETWORK` to the name of the existing Docker network that contains Stalwart. List network names with `docker network ls`. The included Compose file joins that external network. With a service named `stalwart`, the default `STALWART_JMAP_URL` and `STALWART_UPLOAD_URL` work as-is. Otherwise set them to the reachable JMAP and upload endpoints.

4. Build and start it:

   ```sh
   docker compose up -d --build
   docker compose logs -f group-sent-hook
   ```

   Confirm that the running container is live:

   ```sh
   docker compose exec group-sent-hook python -c "from urllib.request import urlopen; print(urlopen('http://127.0.0.1:8080/healthz').read().decode())"
   ```

## Add the Stalwart hook

In the Stalwart Web UI, open **Settings → MTA → Filters → MTA Hooks** and create an MTA Hook with these values:

- **URL:** `http://group-sent-hook:8080/mta-hook`
- **Stages:** `data` only
- **HTTP authentication:** `Bearer`, with the token set to `GROUP_SENT_HOOK_TOKEN`'s value
- **Temporary failure on error:** disabled (`false`)

Disabling temporary failures is important: the service itself accepts the SMTP transaction when an import fails, and this setting makes an unreachable hook behave the same way. The MTA Hook request contains the `DATA` event payload, including the authenticated SASL login, message headers, body content, and queue ID.

See Stalwart's [MTA Hooks documentation](https://www.stalw.art/docs/mta/filter/mtahooks/) if you configure hooks through its API or another configuration interface.

## Security notes

- Keep `.env` private. It contains the Stalwart credential and hook bearer token.
- Do not publish port 8080 to the host unless required. The included Compose file intentionally has no `ports` entry.
- Restrict the service to the internal Docker network shared with Stalwart.
- The container uses a read-only filesystem, drops Linux capabilities, and runs as an unprivileged user.

## Troubleshooting

`docker compose logs group-sent-hook` shows failed imports. Common causes are an unreachable JMAP URL, an invalid administrator account ID, missing group Sent Items mailboxes, or a sender that is not a member of the target group. These errors do not reject the original email by design.
