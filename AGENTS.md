# AGENTS.md

## Purpose

A local UniFi MCP for one UniFi gateway covering the documented Network API: reads, and approval-gated writes. The API key lives only in the broker, a LaunchDaemon (`broker/unifi_service.py`) running as the hidden `_unifibroker` user. The MCP talks to it over a Unix socket only the owner's `unifibroker` group can reach.

## Working rules

- Every write goes through `broker/unifi_changes.py`: preview, the owner's one-time code shown only through `sudo … pending`, then apply with read-back. Never weaken its checks (binding, expiry, attempts, single use, staleness), return the code over the agents' socket, or add a write path around it. No operation has standing authorization; adding one needs the owner's explicit grant for that operation.
- Batches (`preview_batch` in `broker/unifi_changes.py`) hold only routine changes, one per target, under one code. Keep that limit; never let a batch carry a disruptive or destructive change.
- Never run a live write, including a rollback, without the owner's code for that exact change. Test disruptive and destructive operations with fixtures or disposable targets first.
- Credentials (Wi-Fi passphrases, preshared keys, voucher codes) never appear in results, previews, or MCP inputs. Classify any new credential-like spec field in `EXCLUDED_FIELDS` or `REVIEWED_FIELDS`.
- Never read, print, store, or pass the UniFi API key. Do not touch saved secret files. The MCP must not gain any path to the key.
- The broker (`broker/unifi_service.py`, docs/persistent-broker.md) runs as a LaunchDaemon, installed and updated only by the owner with `sudo`. A change to broker code reaches the daemon only through the owner's update; ask for one when a change needs live verification. Never run its install, update, uninstall, set-gateway, set-key, or pending commands, and never read `/Library/Application Support/UniFiBroker/secret` or its `admin` socket. Its install refuses an uncommitted tree; updates run the installed copy so a repo edit reaches the daemon only after the owner reviews its diff. Keep both properties.
- Curated reads return only their `LIST_OPERATIONS` fields; full-API reads return only fields the spec documents. Never add pass-through filtering.
- Internal (unofficial) API operations live in `broker/unifi_internal.py`: each read has a hand-written allowlist with no `x_` fields, and each write is a named operation with fixed fields through the same approval path. Never add a generic internal request, admin, backup, or credential-setting operation. Block, reconnect, radio, firmware, and forget are disruptive or destructive and must stay unbatchable. Write new allowlists from `shapes` (field names only), and keep `src/lib/internal-operations.ts` and `coverage/internal-status.json` in step.
- Normalize gateway records in `src/lib/*-normalizers.ts` with allowlisted fields. Never pass raw records or security configuration through.
- Curated reads send a bare operation name line and get one `{"result"}` or `{"error"}` JSON line back; full-API reads and writes send a JSON object line.
- The broker answers connections on threads (`MAX_CONCURRENT_REQUESTS`, `LISTEN_BACKLOG`); parallel tool calls depend on it.
- Never commit anything from a real network: gateway addresses, TLS pins, site, network, or client IDs, MAC addresses, or device and SSID names. Tests use synthetic values (documentation IPs and MACs, placeholder UUIDs).
- Do not register or install this MCP in any client config unless asked.

## Delivery

Delivery: pull-request

## Verification

```bash
pnpm format:check
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```

After changing `coverage/status.json`, run `pnpm coverage`. Record live evidence there only after a real call against a gateway, without your network's names, IDs, or addresses. When the spec in `spec/` changes, run `pnpm generate:operations`.

Run `pnpm smoke` when a broker is running. It prints counts only.
