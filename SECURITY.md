# Security

## What this protects against

The threat this project is built for is an AI agent, or anything else running as your user account, that misbehaves: through a prompt injection, a bug, or a bad plan.

- **Reading the API key.** The key lives in a file only the `_unifibroker` system user can read, and the broker never returns it. The MCP server, which runs as you, has no path to it.
- **Changing the network without you.** Every write needs a one-time code that the broker shows only through `sudo "$UNIFI_BROKER" pending`. Codes are bound to one previewed change, expire after 10 minutes, allow three attempts, work once, and are refused if the target changed since the preview.
- **Reading credentials.** Reads return only allowlisted fields. Wi-Fi passphrases, preshared keys, and voucher codes never reach the agent, and writes cannot set them.
- **Changing the broker.** The running code is root-owned. A change in the checkout reaches the daemon only after you run `update` with `sudo` and confirm the diff it shows.
- **Talking to the wrong host.** The broker sends the key only to the gateway address you set, and only if the gateway presents the TLS key you pinned.

## What it does not protect against

- **Anything with root or your admin password.** Root can read the key and every approval code. If your agents can `sudo` without a password, none of the above holds.
- **You approving a bad change.** The preview shows the target, diff, impact, and rollback; read it before giving the code.
- **The gateway itself,** other admins of it, or the UniFi API key's own permissions. The key can do anything its UniFi role allows; the broker limits what agents can ask for.
- **Data the agent legitimately reads,** such as client names, IP and MAC addresses, and the system log. Treat MCP output as private to your network.
- **The internal API changing.** It is unofficial. Its reads are allowlisted, so a new field is dropped rather than exposed, but an update can break operations.

## Reporting a vulnerability

Please report security issues privately through GitHub's "Report a vulnerability" on this repository's Security tab, not in a public issue.
