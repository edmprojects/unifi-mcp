# What still needs the console or another API

Checked against the Network API spec, 11.0.104 (`spec/`), searched for each capability by name and by endpoint.

## Network application: read-only in the API

These have list reads (`unifi_read`) but no documented write, so changes still need the console:

- WAN interfaces (`getWansOverviewPage`)
- VPN servers and site-to-site tunnels (`getVpnServerPage`, `getSiteToSiteVpnTunnelPage`)
- RADIUS profiles (`getRadiusProfileOverviewPage`)
- Device tags (`getDeviceTagPage`)
- Pending devices (`getPendingDevicePage`); adoption itself is a write (`adoptDevice`)

## Network application: not in the API

No documented operation, read or write:

- Port forwarding, static routes, traffic routes, QoS and traffic shaping
- Client blocking, client names and notes, fixed IPs and DHCP reservations (the only client actions are guest authorize and unauthorize)
- Switch port configuration: port profiles, VLAN tagging, PoE mode, link speed (the only port action is a PoE power-cycle)
- Device actions other than restart: firmware upgrades, locate or LED, provisioning
- Radio settings: channels, transmit power, channel width (device statistics may report some values read-only)
- Threat management (IDS/IPS), content filtering, ad blocking
- Events, alarms, traffic insights and flow history (the internal API's system log and traffic reads cover events and per-app usage)
- Speed tests, packet capture

## The internal Network API

The Network application's own web app uses an undocumented internal API at `/proxy/network/api/`, which covers much of the list above: client names and notes, client blocking, fixed IPs, and radio and port settings. It can change with any update and has no spec, so internal responses cannot be filtered from documented fields, and they carry credentials (Wi-Fi passphrases, RADIUS secrets, WAN passwords).

A read-only probe confirmed that a local Network API key is accepted there, with no console login. Built in `broker/unifi_internal.py` and tracked in the coverage matrix's internal section: ten reads (active and known clients, health, devices, neighboring APs, port forwards, static routes, port profiles, the system log, traffic by app) and twelve writes. Record edits: rename a client, set its note or fixed IP, rename a device, set its LED, set an access point radio's channel, width, or transmit power. Actions: locate a device, block, unblock, reconnect, or forget a client, upgrade a device's firmware. Each write is a named operation with a fixed set of fields, through the same preview, approval code, and read-back as other writes; only routine ones can be batched. A field-names-only discovery read (`shapes`) covers the dashboard, which has no allowlist.

Deliberately not added: admin accounts, backups (they contain every secret), anything that sets a credential, site and console actions, security settings such as IPS, port-forward, route, and port-profile writes, spectrum scans (they disconnect clients), and any generic internal request. A speed test command was left out: it is not in the reference client, and `health` already reports the latest result.

## By design in this MCP

- **Wi-Fi passphrases and preshared keys** cannot be set or read. Creating a WPA-Personal SSID needs a passphrase, so it stays in the console. Updates to existing SSIDs resend the current passphrase without exposing it.
- **Hotspot voucher codes** never appear in results; created codes print only in the broker's Terminal.

## UniFi OS (console)

The Network integration API does not reach UniFi OS itself:

- Console and device firmware updates and update schedules
- Backups and restores
- Admins, roles, SSO, remote access, and API keys
- Console settings: name, time zone, notifications, syslog and SIEM forwarding
- Other applications installed on the console

UniFi OS has its own internal API behind a console login session, not an API key. Using it would need a separate credential and design.

## UniFi Protect

Protect is a separate application with its own integration API (`/proxy/protect/integration/v1/`, an API key per console), not covered here. It may also run on a different console than the gateway. Covering it would be a separate broker operation set and key.
