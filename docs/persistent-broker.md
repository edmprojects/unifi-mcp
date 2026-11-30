# Broker design

The broker is the only process that holds the UniFi API key. It runs permanently, under its own user, from code agents cannot write, and only the owner can see the codes that approve its writes.

## Assumptions

- **macOS**, with FileVault on. The broker is a LaunchDaemon and uses `dscl`, `dseditgroup`, `launchctl`, and `tmutil`.
- **Agents run as the owner's account and cannot `sudo`.** Check this with `sudo -n true` from an agent's shell: it should report that a password is required. If an agent can `sudo`, it can read the key and every approval code, and this design does not hold.
- **`/usr/bin/python3`** is Apple's Python 3.9 from the Command Line Tools or Xcode. The broker uses only the standard library. Removing the Command Line Tools stops the broker.
- **One site.** The broker refuses to start if the gateway reports more than one.

## Design

| Piece         | Persistent broker                                                                                                                                                  |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Identity      | Hidden system user `_unifibroker`, no shell or login                                                                                                               |
| Code          | Installed root-owned in `/Library/Application Support/UniFiBroker/`, not writable by agents                                                                        |
| Gateway       | `/Library/Application Support/UniFiBroker/gateway.json`: address and TLS public-key pin, root-owned, set with `set-gateway`                                        |
| Key           | `/Library/Application Support/UniFiBroker/secret/api-key`, owner `_unifibroker`, mode `0400`, in a `0700` directory; FileVault at rest; excluded from Time Machine |
| Lifecycle     | LaunchDaemon `io.github.ethandm.unifi-broker`: starts at boot, restarts after a crash                                                                              |
| Client socket | In `/Library/Application Support/UniFiBroker/run/`, owned by `_unifibroker`, connectable only by the `unifibroker` group (the owner)                               |
| Approvals     | `sudo "$UNIFI_BROKER" pending` prints the plan and code                                                                                                            |

### The owner command

The owner runs the installed, root-owned command by its full path, `/Library/Application Support/UniFiBroker/bin/unifi-broker`, written below as `$UNIFI_BROKER`:

```bash
UNIFI_BROKER="/Library/Application Support/UniFiBroker/bin/unifi-broker"
```

It is not placed on the owner's `PATH`: `/usr/local/bin` is often writable by the owner's account, so anything running as the owner could replace a command there that is later run with `sudo`.

### Approvals

A LaunchDaemon has no Terminal, so approval codes go to a second, admin-only socket in a directory only `_unifibroker` and root can enter. `sudo "$UNIFI_BROKER" pending` connects to it and prints the pending change's target, diff, impact, rollback, and code, plus notices such as created voucher codes. Agents cannot `sudo`, so they cannot reach it. Each approval is bound to one change, expires after 10 minutes, allows three attempts, is single use, and is refused if the target changed since the preview. Desktop notifications were rejected because anything running as the owner can read them.

### The gateway

`sudo "$UNIFI_BROKER" set-gateway <address>` connects to the gateway, shows the SHA-256 pin of the public key in its self-signed certificate, and stores the address and pin once the owner types `yes`. Every request then goes through curl with `--pinnedpubkey`, so a different key fails the request rather than sending the API key elsewhere. This is trust on first use: run it on your own network. If the gateway's certificate is replaced (a factory reset, for example), requests fail until the owner runs `set-gateway` again.

### Key handling

`sudo "$UNIFI_BROKER" set-key` reads a new key at a hidden prompt, writes it atomically with the ownership above, and restarts the daemon. Rotation is the same command followed by revoking the old key in UniFi. Root, and anyone with the owner's admin password, can read the key file; FileVault protects it only while the Mac is off or locked at boot. The key file's folder is excluded from Time Machine with a folder attribute (`tmutil addexclusion` without `-p`), which needs no Full Disk Access; `set-key` refuses to store a key if the exclusion is missing.

### Install and updates

Running a repo script with `sudo` runs code the owner's account, and so any agent, can edit. Only the first install does that: the owner reviews the repo, then runs `sudo /usr/bin/python3 -I broker/unifi_service.py install`.

Every later update runs the installed, root-owned copy: `sudo "$UNIFI_BROKER" update --repo <checkout>`. It refuses uncommitted broker or spec changes, then shows a diff it computes itself between each installed file and the repo's version. It does not use `git diff`, whose output the repo's own git configuration can alter, and it runs git as the owner rather than root. It asks for confirmation, copies the files root-owned, records the commit, and restarts the daemon with launch settings rendered by the newly installed code. An agent's edit to the repo reaches the running broker only after the owner reads that diff and confirms.

An update from an install that used an earlier launchd label loads the new label from the old plist path; the following update or uninstall removes the old plist.

### The MCP side

The MCP server runs as the owner and connects to the client socket. It refuses a socket the broker's user does not own, or whose directory other users can enter. The owner gains the `unifibroker` group at install, so a long-running MCP client needs one restart afterwards to pick it up.

### Uninstall

`sudo "$UNIFI_BROKER" uninstall` stops the daemon and removes its files, the gateway pin, the user, and the group. It deletes the key file only after confirmation.
