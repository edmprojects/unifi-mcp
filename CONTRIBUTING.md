# Contributing

## Scope

A local MCP server for one UniFi gateway, with the API key held by a separate broker and every write approved by the owner. Keep the boundary intact before adding coverage.

## Prerequisites

- macOS, Node.js 22+, and `pnpm`
- `/usr/bin/python3` (Apple's Command Line Tools) for the broker and its tests
- For live checks only: an installed broker and a gateway you can safely test against

## Verification

Run this before opening or updating a pull request:

```bash
pnpm format:check
pnpm lint
pnpm typecheck
pnpm test        # vitest, then the broker's Python tests
pnpm build
```

After changing `coverage/status.json` or `coverage/internal-status.json`, run `pnpm coverage`. After changing the spec in `spec/`, run `pnpm generate:operations`. With a broker running, `pnpm smoke` walks every read and prints counts only.

## Rules every change keeps

- Every write goes through `broker/unifi_changes.py`: preview, the owner's one-time code shown only through `sudo … pending`, then apply with read-back. Never weaken its checks (binding, expiry, attempts, single use, staleness), return the code over the agents' socket, or add a write path around it.
- Batches hold only routine changes, one per target. Block, reconnect, radio, firmware, forget, and every destructive change stay unbatchable.
- Credentials (Wi-Fi passphrases, preshared keys, voucher codes) never appear in results, previews, or MCP inputs. Classify any new credential-like spec field in `EXCLUDED_FIELDS` or `REVIEWED_FIELDS`.
- Curated reads return only their `LIST_OPERATIONS` fields; full-API reads return only fields the spec documents. No pass-through filtering.
- Internal API operations live in `broker/unifi_internal.py`: each read has a hand-written allowlist, and each write is a named operation with fixed fields. No generic internal request, admin, backup, or credential-setting operation. Keep `src/lib/internal-operations.ts` and `coverage/internal-status.json` in step.
- The MCP never gains a path to the API key, and the broker's install keeps refusing uncommitted broker or spec changes.
- Test disruptive and destructive operations with fixtures. Record live evidence in `coverage/` only after a real call, and keep it free of your network's names, IDs, and addresses.

See [AGENTS.md](AGENTS.md) for the full list, which coding agents also read.
