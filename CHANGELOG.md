## [v2.22.4] - 2026-12-06
- chore: **base images updated.** The builder moves `golang:1.23-alpine` → `golang:1.26-alpine`; the runtime stage pins `alpine:3.25` instead of floating `alpine:latest` so builds are reproducible; `demo/Dockerfile` moves to `node:24-alpine`; CI `GO_VERSION` 1.22.2 → 1.26.

## [v2.22.3] - 2026-09-16

### Fixed
- **A Failed Install Left The Host Unmanaged, And Poisoned Every Install After It**: `install.sh` stops a running agent before replacing its binary, and step 6 deliberately does not restart an agent that was already stopped when the installer began — so that an upgrade cannot override an operator who stopped it on purpose. That rule cannot tell "the operator stopped this" from "the previous run of this very script stopped it and then aborted", and the second case is self-perpetuating: run one stops the agent and dies, run two sees it stopped, decides the stop was deliberate, prints `Theta Agent installation complete!` and leaves the machine with no agent running. Observed for real on the back of the v2.22.2 `verify` bug — the run carrying the *fix* is the one that left the host down. The installer now records that **it** was the one that stopped the agent, and an `EXIT` trap restarts it if the script exits non-zero before reaching the start step; the original exit status is preserved. Restoring the state the host was in is always defensible, and it is strictly better than a host that silently drops out of the fleet.
- **"Leaving It Stopped" Was A Green Success Line**: the branch that deliberately declines to start the agent logged at `[+]` and was immediately followed by `Theta Agent installation complete!`, so an install that ended with no agent running read exactly like one that worked. It is now a red warning that says `THIS HOST IS NOT RUNNING AN AGENT` and how to start it.

### Security
- **`agent.yml` Was Installed World-Readable With A Fleet Credential In It**: `install.sh` ran `chmod 644` on a file holding the **join key** — which is fleet-wide and can enrol any host — and, after enrolment, this host's own auth token. Every local user on the machine could read both. The daemon has always disagreed: `PersistEnrollment` writes the file at 0600 and chmods it explicitly afterwards. So the installer was widening permissions the agent then tightened, and the exposure window closed only if enrolment succeeded — on a host that never enrolled, which is exactly the host someone re-runs the installer on, the join key stayed world-readable indefinitely. Now 0600 at install time. The tray's "Open Config" menu item needs privileges to open it, as it already did on any host that had enrolled once.

## [v2.22.2] - 2026-09-16

### Fixed
- **`verify` Rejected The Only Install Command The Directory Hands Out**: the v2.22.0 pre-flight check treated an empty `public_key` as fatal unconditionally, but on the join-key path there is nothing that could have filled it in yet — the directory issues the public key in the enrolment config frame, and `PersistEnrollment` writes it to `agent.yml` on first connect. So the copy-paste line from Directory → Install Agent (`install.sh --url … --join-key …`, which is what the resource page generates and what `install.sh`'s own usage text calls "the normal path") wrote a config with `public_key: ""`, failed its own verification, and aborted the installer *before* the service was installed. The host was left with a binary, a config, and no agent. Empty is now accepted only while a host is awaiting enrolment — with `auth_token` set it is still fatal, since an enrolled host that has no signing key will silently refuse every command it is sent, which is the failure the check exists to catch. A malformed key (bad base64, wrong length) stays fatal on both paths: the directory only ever sends a good one, so garbage there came from a bad `--public-key` and enrolment will not repair it. Regression test covers the exact config `install.sh` writes for the join-key flow, which the old tests missed because every one of them set a valid `public_key` alongside the join key.
- **`verify` Failed As A Non-Root User Because The WireGuard Key Is Root-Only**: `wg_private.key` is mode 0600 owned by root by design, so an operator running `theta-agent verify` by hand got `permission denied` reported as a fatal problem — "1 problem(s) will stop this agent working" about a completely healthy install. A permission error when not running as root is now a warning that says to re-run as root; for the service itself (root) an unreadable key is still fatal, because then it really is broken.

## [v2.22.1] - 2026-09-13

### Fixed
- **A Zero Reading Was Indistinguishable From No Reading**: every numeric field on a `ServiceMetric` carried `omitempty`, so a legitimate zero was dropped from the telemetry frame entirely and the directory rendered it as a blank rather than a value. `cpu_usage_percent` is the sharpest case: the protocol defines `-1` as the "no sample yet" sentinel *precisely* so that `0` can mean zero — and `omitempty` kept the `-1` while dropping the `0`, which is the contract exactly backwards. An idle service (the common case) reported no CPU figure at all, and a service that had never restarted reported no restart count. `cpu_usage_percent`, `cpu_ns`, `memory_bytes`, `n_restarts`, `uptime_seconds` and `triggered_count` are now always sent. The string fields keep `omitempty`: an absent `next_run`/`status`/`substate` genuinely means "not applicable to this subtype", which is a different thing from a number that happens to be zero.

### Changed
- **`gofmt`**: the five files that were not gofmt-formatted now are. No behaviour change; `gofmt -l .` is clean for the first time.

## [v2.22.0] - 2026-09-12

### Fixed
- **Every Command Response Was Discarded By The Directory**: `sendResponse` wrote a bare `{"status": …, "message": …}` with no `type`, and the directory drops any frame without a string `type` — silently, since an unparseable frame is not worth a log line per connection. So *no* command answer this agent ever sent was recorded: the fleet view's "last response" was permanently null, `arbitrary_bash` and `fetch_logs` output never reached the UI, and the directory's `case 'response'` handler was unreachable code. All five rich responses (`fetch_logs`, `desktop_control`, `systemd_action`, `arbitrary_bash`, `zpool_scrub`) wrote the same envelope-less shape. Everything now goes out as the `{type: "response", payload}` envelope PROTOCOL.md §3.4 has always specified, and `desktop_control`/`systemd_action` report `status: "error"` when the underlying command failed instead of `"ok"` with an `error` field nobody reads. A new test helper asserts the envelope, so the contract is covered rather than assumed.
- **Re-Enrollment Was A One-Way Door (contract G-2, agent half)**: the directory has required `?prev_token=` — the token the host held before its enrollment was cleared — before a join key may re-enroll a hostname it already knows, since the H1 takeover fix. The agent never implemented its half: `prev_token` appeared nowhere in the codebase and `ClearEnrollment` blanked `auth_token` outright. So `theta-agent reset-enrollment` and the tray's re-enroll both left the host dialling with its join key, colliding with its own hostname, and rejected `4001` with a 5-minute backoff **forever** — recoverable only by deleting the agent row in the directory by hand. `ClearEnrollment` now moves the superseded token to `prev_auth_token`, the dial presents it in an `X-Theta-Prev-Token` header (a header, not the query string, for the same reason the credential itself is one), and `PersistEnrollment` clears it once spent. It is never returned by `Credential()` — it is proof of continuity, not a credential.
- **Tray "Re-Enroll" Could Brick A Host**: `reinit` called `ClearEnrollment` unconditionally, while the CLI's `reset-enrollment` refuses when `agent.yml` holds an `auth_token` but no `join_key` — which is the normal post-enrollment state, since the join key is blanked once the host holds its own token. Pressing it left the daemon looping on "nothing to authenticate with" until an operator edited the file by hand. The tray path now applies the same guard and logs which file to fix.
- **A Pushed IAM Policy Could Lock Root Out Of The Machine**: `applyAccessControl` wrote the directory's group list into `/etc/security/access.conf` followed by `-:ALL:ALL`. Root is in no LDAP group, so a pushed list that did not happen to cover a host's administrators denied every login including the console — and the console is the only way back in. `+:root:ALL` is now written first, whatever the directory sent: a remote policy push must not be able to make a host unrecoverable.
- **Capabilities Reported Two Things That Were Not True**: `shutdown` was reported as unconditionally available while the command is gated by the *reboot* capability, so the directory offered a button that could only ever be refused; and `storage` — the gate on `zpool_scrub` — was not reported at all, leaving no way to know whether a scrub would be accepted.

### Added
- **Telemetry: `uptime_seconds` And `wireguard` State**: the directory's driver has always read both off the telemetry frame and neither was ever sent, so host uptime rendered as null and a `wireguard` resource rendered an empty peer list that meant nothing. `wireguard` carries `{active, ready}` — whether the interface is up, and whether `wg`/`wg-quick` are installed at all, which is what separates "configured and down" from "this host can never bring it up". Both come from state the agent already has; no extra process per tick.

### Changed
- **`services` Is Always On The Wire, Even When Empty**: it was `omitempty`, so "I have no services any more" was indistinguishable from "I am an older agent that does not report services" — and the directory consequently could never prune a service child, making PROTOCOL.md §3.5's promise that a service removed from `agent.yml` loses its resource "on the next reconciliation" false since it was written. An empty list is now explicit, which is what lets the directory prune safely.
- **`install.sh` Fetches The Binary From The Directory First**: `setup.sh` stages every artifact for the suite's pinned agent version into the directory's `/resources/theta-agent/` and serves it with a `SHA256SUMS` — which is already where `theta-agent update` fetches from — but this script went straight to GitHub's `releases/latest` regardless. An air-gapped or egress-filtered host could not install at all despite the bytes sitting on the directory it was being pointed at, and a host that *could* reach GitHub landed on a different build than the directory serves, so its first self-update moved it backwards. It now prefers the directory (verifying against the served manifest) and falls back to GitHub.
- **PROTOCOL.md v1.4.0**: documents `?prev_token=` / `X-Theta-Prev-Token` (§1.1), the `site_name` and `organization_name` config fields (§4.0) which were being sent and written down nowhere, the response envelope and why a typeless frame is dropped (§3.4), the new telemetry fields (§3.2), service-pruning semantics (§3.5), `zpool_scrub` in the signed-command table, a new §4.6 on who actually sends `iam_apply` and which parts of the payload are deliberately *not* derived, and a warning that the signed-command table and the directory's `HIGH_RISK_COMMANDS` drifting apart is silent in both directions.

## [v2.21.9] - 2026-09-01

### Changed
- **`DESIGN.md` §5 Corrected for v2.21.8**: Still described only the WS-command trigger and a "rotation/invalidation event pushed down the channel" that was never actually implemented separately from that command. Updated to list both real triggers (the signed command, and the v2.21.8 connect-time pull) and the backup/PEM-validation safety behavior added alongside it. No code change.

## [v2.21.8] - 2026-09-01

### Added
- **Agent-Pulled Configuration: Connect-Time Secrets Pull**: The agent now renders its configured secret templates (`secrets.go`) on every successful WebSocket connect, not only when an operator sends a signed `render_secrets` command — so a target that drifted while the agent was offline (or was never rendered because the command arrived before enrollment finished) self-heals on reconnect instead of waiting for someone to notice and push again. Gated by the same `secrets` capability as the existing command; backgrounded so a slow secrets fetch can never delay the WS session establishing.

### Fixed
- **Secret Render Could Silently Destroy a Working Cert With No Recovery Path**: `renderOne` had no content validation and kept no backup, so a template referencing a secret path that doesn't exist yet — previously harmless since rendering only ever ran on an explicit operator command — would render an empty string over a live PEM file with nothing to restore. Now: rendered content that looks like PEM (`-----BEGIN`) must actually decode as non-empty PEM or the render is rejected (old file kept, reload skipped), and any successful render backs up what it's replacing to `<target>.bak` first. Non-PEM targets are unvalidated, exactly as before — this covers Proxy/TLS material, not config validation in general.

## [v2.21.7] - 2026-09-01

### Fixed
- **Desktop Tray Flapping Between Home and Away With No Network Change**: `localSiteSeen()` mirrored the raw result of the single most recent 30s mDNS poll, so one dropped multicast response (ordinary WiFi driver power-save / IGMP snooping loss, unrelated to which network the host is on) instantly flipped cached "home" state to "away." If the 60s home-monitor tick sampled during that transient gap, it pushed a yellow tray update that self-corrected on the next tick 30-60s later — a visible flap with no underlying network change. The last *positive* sighting is now tracked separately from the last poll, so a single missed poll no longer clears it; sustained absence (site actually gone) still reads as away within the existing 90s window.
- **WireGuard Tray State Stale After Remote `wireguard_remove`**: The `wireguard_remove` WebSocket command cleared `VPNActive` but, unlike `wireguard_apply`, never triggered an immediate tray status push — so the tray could show a stale VPN-active state for up to 60s after a directory-initiated tunnel removal.

## [v2.21.6] - 2026-08-30

### Fixed
- **WireGuard Interface Teardown on Daemon Shutdown**: Added active WireGuard cleanup (`defaultPlatformOps.RemoveWireGuard()`) when daemon receives SIGTERM/SIGINT or stops, preventing lingering kernel interfaces and broken default routes after the agent is stopped.
- **Systemd Service Post-Stop Cleanup**: Added `ExecStopPost=-/usr/bin/wg-quick down theta-mesh` to `theta-agent.service` unit definition.
- **Desktop Companion Config Access**: Updated `install.sh` to add the active desktop user (`$SUDO_USER`) to the `theta-secrets` group and set configuration file permissions so non-root desktop applications and "Open Config" in the tray companion work seamlessly.

## [v2.21.5] - 2026-08-30

### Fixed
- **Site Name and Brand Synchronization**: Added `site_name` extraction and dynamic site name resolution to `homeState`, automatically reflecting the home directory site branding in the desktop tray status.
- **Config Message Tray Refresh**: Triggered immediate tray status recalculation whenever the directory pushes initial/reconnected config payloads.

## [v2.21.4] - 2026-08-30

### Fixed
- **Tray IPC Permissions**: Fixed tray IPC peer credential gating (`peer euid != 0`) that erroneously blocked the desktop user from disconnecting VPN, toggling auto-vpn, or changing internet exits from the tray UI. Root check is now strictly reserved for privileged admin CLI commands (`reinit`, `register_service`, `unregister_service`).
- **Remote Exit & Auto-VPN Tunnel Coordination**: Enabled explicit remote exit selection in `wantWireGuardUp()` so selecting a remote exit brings up the tunnel regardless of auto-vpn preference, while selecting local breakout cleanly disconnects and keeps the tunnel down at home.
- **Immediate Tray UI Synchronization**: Added proactive status broadcast upon all tray commands (`set_auto_vpn`, `vpn_connect`, `vpn_disconnect`, `set_exit`) and config pushes so the UI immediately reflects current WireGuard state.

## [v2.21.3] - 2026-08-30

### Fixed
- **Passive mDNS Home Sensing**: Enabled background mDNS browsing loop unconditionally so home detection can sense the local site broadcast domain on the LAN without requiring `local_discovery: true` (hosts override).
- **Config Payload Processing**: Fixed early return on `enrolled: true` in the WebSocket config handler, ensuring `site_lan_endpoint`, `site_public_ip`, and `organization_name` are extracted and applied on initial enrollment.
- **Multiple LAN Endpoints Support**: `homeEndpoints` now supports comma-separated LAN endpoint lists, probing both the stack host reverse proxy and local DNS resolver.

## [v2.21.2] - 2026-08-30

### Fixed
- **Ignore `unknown` / `none` / `default` location values when sending site hint**: When `location` in `agent.yml` is set to `unknown` or `default` (from default installation), `resolveSiteHint` now treats it as no site specified rather than sending `?site=unknown` to the directory during self-enrollment.
- **Default install configuration**: `install.sh` now sets `location: "default"` instead of `location: "unknown"` and ignores placeholder locations.

## [v2.21.1] - 2026-08-29

### Fixed
- **The agent no longer compiled on Windows.** The v2.21.0 tray IPC peer-credential check called `syscall.Ucred` / `syscall.GetsockoptUcred` unconditionally — Linux-only symbols — so `go build` failed on Windows (and the Windows release job, which runs `go test` before compiling, could never publish artifacts). `peerEuid` now lives in a Linux file carrying the real `SO_PEERCRED` implementation and a portable fallback: on Windows, where AF_UNIX exposes no peer-credential interface, mutating tray commands are accepted exactly as before v2.21.0 (the gate there is the ACL on `%ProgramData%\Theta42`, where the socket lives); every other non-Linux platform takes the safe default and refuses.

## [v2.21.0] - 2026-08-29

### Fixed
- **Local IPC privilege escalation hardening (H6):** Enforced `SO_PEERCRED` checks on `/run/theta/tray.sock` requiring mutating commands (`restart`, `update`, `reload`) to originate from EUID 0 (root).
- **Cryptographic command envelope verification (H7):** Implemented strict Ed25519 signature verification across all desktop control actions, service restarts, and update binary payloads over `{type, payload}` canonical envelope (Contract G-1).
- **Service name validation and config permissions (H9):** Added service name character allowlist (`[a-zA-Z0-9_-]+`), explicit `0600` permissions when writing `agent.yml`, and literal string replacements for `/etc/hosts` entries.
- **WebSocket limits and deadlines (M13):** Set 1 MiB message read limits, explicit pong handlers, read deadlines, and timeouts on binary downloads.
- **Connection backoff on superseded code (M14):** Added backoff jitter when receiving close code `4002` (superseded connection).
- **Tray socket multi-path binding (M15):** Dial and bind sequentially across `/run/theta/tray.sock`, `/run/user/<uid>/theta-agent/tray.sock`, and `%LOCALAPPDATA%\ThetaAgent\tray.sock`.
- **Nil dereference protection (M16):** Added nil checks across discovery data gathering and WebSocket URL parsing.
- **Cron probe path traversal protection (M30):** Validated service names before probing `/etc/cron.*` to prevent directory traversal.
- **Zpool scrub support (M31):** Implemented verified `zpool_scrub` control handler.
- **Verbose logging flag (L4):** Guarded high-volume debug logs behind `verbose_logging` configuration option.
- **WebSocket Authorization Header (L5):** Added `Authorization: Bearer <token>` HTTP header during WebSocket handshake.

## [v2.20.0] - 2026-08-28

### Added
- **The agent tells the directory which site it is at when it self-enrols.** A join-key connection now carries `?site=<slug>`, resolved in order: `location` from `agent.yml` (an operator said so; nothing overrides it), then the `site` TXT field of a local `_theta-suite._tcp` mDNS announcement that fronts the very host the agent is already configured to talk to, then empty — in which case the directory files the host under its own current site. Without this a self-enrolled machine landed wherever the directory guessed, which is how a host ends up in the wrong site inheriting the wrong access.

  The hint is a **label, not a credential**: the join key and TLS decide whether the agent gets in at all, which is what makes taking it from unauthenticated mDNS acceptable here. The "fronts our own `server_url` host" condition is load-bearing — without it any site announcing on the segment could label us. It is sent **only** when `AuthToken` is empty, so it can never be read as a roaming signal for an already-enrolled agent, and unlike `StartLocalDiscovery` it does not require `local_discovery: true`: reading a hostname off the wire once is a much smaller thing to consent to than rewriting `/etc/hosts` system-wide.

  Requires theta-directory ≥ v2.35.0, which also fixes the other half of this: join-key enrolment used to *require* a `?site=` that no shipped agent sent.

## [v2.19.0] - 2026-08-28
### Fixed
- **`theta-agent register` reported failure for a successful registration.** The CLI pushed the frame over its own one-shot WebSocket, but the directory allows one connection per agent: the new connection superseded the daemon's (4002) and the daemon's immediate reconnect superseded the CLI's in turn, so the frame was lost and the command printed "could not notify Theta Directory" while the telemetry fallback quietly created the child 30s later. The CLI now hands the frame to the running daemon over the tray IPC socket and the daemon pushes it over its own stable connection — no competing connection, no race. A one-shot WebSocket remains as the fallback for hosts whose daemon is down.

## [v2.18.0] - 2026-08-27
### Changed
- **Local discovery is now opt-in** (`local_discovery: true` in agent.yml). The /etc/hosts override is a system-wide change and a wrong one breaks every client on the machine, not just the agent; it used to default on.
- **Local discovery only overrides https directories.** The certificate check is what proves the LAN address actually serves the hostname; a plain-http directory has no such proof and is never overridden (the shipped version exempted http and committed unverified overrides).
- **Discovery reports the host's primary MAC** (`mac_address`), so the directory can build a stable identity that survives hostname changes and IP churn.


### Fixed
- **`theta-agent update` failed with "invalid cross-device link" on Linux.** The download was staged in `/tmp` (often a tmpfs) and the install renamed it over the running binary on another filesystem — `os.Rename` cannot cross devices, so every self-update on such hosts died at the install step. The download is now staged in the destination binary's directory, keeping the rename atomic on one filesystem.

## [v2.17.0] - 2026-08-27

### Added
- **White-label branding from the directory.** The directory pushes `organization_name` in the WebSocket `config` frame on every agent connection. The agent displays it in the tray title/tooltip (replacing the hardcoded "Theta Agent") and applies it to the Windows logon tile (overriding `credential_provider_name` from `agent.yml`). Set once in the Directory Configuration UI, replicated to all sites, and every enrolled agent shows it.

## [v2.16.0] - 2026-08-26

### Fixed
- **Self-update was broken on every platform and failed silently.** `downloadBinary` removed its own temp file before `ApplyUpdate` could install it (`defer os.Remove(tmpPath)`), so the downloaded-and-verified binary was deleted a moment after it was fetched. Linux's `os.Rename` and Windows's staged-`.new` helper swap both received a path that no longer existed — self-update could never actually replace the running binary. The caller now owns the temp file. Regression-tested (`TestDownloadBinaryKeepsTempFileForCaller`).
- **`update_binary` was gated behind the `arbitrary_bash` capability.** A host with `arbitrary_bash: false` — the security-conscious default — could not be self-updated from the Directory even though it held the Ed25519 signing key that already verifies the command. Self-update is its own signed high-risk operation; the arbitrary_bash coupling is gone. Regression-tested (`TestUpdateBinaryNotGatedOnArbitraryBash`).

### Changed
- **`theta-agent update` now sources the binary from THIS host's Theta Directory** (`/resources/theta-agent/<artifact>`), not from GitHub releases, and verifies it against the directory's `SHA256SUMS` manifest before staging. The old path downloaded straight from GitHub with no integrity check at all. This matches the air-gap design (DESIGN-WINDOWS.md §9/§10): the SSO mirrors release artifacts into its resource tree and self-update stays on the LAN. An unenrolled host with no `server_url` now fails loudly instead of fetching from an external host.

## [v2.15.0] - 2026-08-25

### Fixed
- **The mesh tunnel could never come up on a stock Debian/Ubuntu host, and nothing said so.** The WireGuard *kernel module* ships with every supported kernel, so it is easy to conclude WireGuard "is present" — but `wg` and `wg-quick` come from a separate `wireguard-tools` package that a desktop image does not install, and `install.sh` neither installed nor checked for it.

  The result was a failure with no visible symptom. The host enrolled into the mesh, was allocated an address, had its peer added at the site gateway, received its pushed peer config over WSS and wrote it to `/etc/wireguard/theta-mesh.conf`. Home detection worked; auto-VPN correctly fired on the first away network. Every layer reported success. The last step then said

  ```
  wg-quick up theta-mesh: exec: "wg-quick": executable file not found in $PATH
  ```

  once, into the journal — and the tunnel simply never existed. The tray's "connect" button showed that same raw exec error, which names no package and suggests no fix.

  Three changes: `install.sh` installs `wireguard-tools` (apt/dnf/yum/pacman/zypper/apk) and warns loudly if it still is not there afterwards; the agent checks for the tools at startup and logs one actionable line naming the package for this distribution; and `ApplyWireGuard` refuses **before** writing the config, so a host with no way to run it is not left holding a peer config it cannot use.

- **`install.sh --install-sssd` / `--ldap` did nothing.** `install_sssd_deps()` was defined at the top of the script and never called once — the flag set `INSTALL_SSSD=1` and nothing ever read it. A host installed with `--install-sssd` got no SSSD, no PAM integration and no indication that the flag had been ignored.

- **Coming home tore down an exit chosen on purpose.** Auto-VPN tested home/away and nothing else, so a device routed through another site for geolocation lost that exit the moment it reached the home LAN — the one place the user had explicitly said what they wanted, and the only place it was ignored. The rule is now stated once, in `tunnelShouldBeUp`: away means up; a **remote** exit means up wherever you are; home with your own site (or nothing) selected means down. Selecting your own site is not an exit — it is what a device at home is already doing.

- **A pushed peer config forced the tunnel up.** `wireguard_apply` ran `wg-quick up` unconditionally, so pushing a config to a host sitting at home raised the tunnel and the next home-monitor tick tore it straight back down. That flapped on every exit change, and it is why nothing could hand a device its config at enrolment. Storing and connecting are separate now (`PersistWireGuard` / `ApplyWireGuard`): the config always lands on disk, and it is raised only when it should be up. With `auto_vpn` off the user drives the tunnel — a push refreshes a live one and never raises one they left down.

- **Re-applying a config over a live tunnel failed outright.** `wg-quick up` refuses an interface that already exists (and `/installtunnelservice` will not replace a running service), so the one case that re-pushes a config — changing your exit — was the case that could not work. Both platforms cycle the tunnel now.

### Added
- **`wireguard_ready` in the discovery payload**, alongside the existing capability flags (and `wireguard` itself, which was never reported at all). Enabled is a policy setting; ready is whether `wg-quick` is actually installed. They came apart silently before — a host could be enrolled in the mesh, with a live peer at the gateway, and have no way to bring the interface up.
- **`siteId` / `exitSiteId` on `wireguard_apply`.** The Directory already knows both; sending them with the config means the agent decides whether the tunnel should be up without a round trip, and without acting on a cached exit list. `PROTOCOL.md` §4.3.1.

### Documentation
- `PROTOCOL.md` §4.3 records that storing a config and connecting are separate decisions, and §4.3.1 documents the home/away/exit table the tunnel state is derived from.

## [v2.14.0] - 2026-08-25

### Added
- **`theta-agent reset-enrollment`** — discard the credentials this host holds so it enrolls again from its join key. `--keys` additionally deletes the WireGuard private key. `ConfigManager.ClearEnrollment()` already did the right thing but was reachable only from the tray's "re-enroll" menu item, which is not present on a headless host — which is where re-keying actually happens.
- **Service control understands what kind of service it is.** `systemd_action` now carries a `subtype`, and the agent dispatches on it: `systemctl` for systemd, `docker`/`podman` for containers, `rc-service` (arguments reversed) for OpenRC. See `PROTOCOL.md` §4.5.

### Fixed
- **Re-running the installer against a rebuilt Directory left the host talking to nothing.** `Config.Credential()` prefers `auth_token` over `join_key`, and `config-set` only ever writes the values it is given — so a stale token from the previous Directory stayed in `agent.yml`, won the preference, and was rejected on every connect, while the join key that would have worked sat in the same file and was never tried. `public_key` fails the same way in the other direction: it is the *Directory's* Ed25519 signing key, so a Directory rebuilt from scratch signs commands the host cannot verify.

  `install.sh` now clears both when the supplied join key differs from the stored one, or when `--url` re-points the host at a different Directory. `--reset-keys` forces it when nothing else changed. The clear refuses to run when there is no `join_key` to fall back on, rather than leaving the host with no credential at all.

- **The installer still replaced a running binary in three situations v2.13.0 did not cover.** The stop was gated on `[ -f /etc/systemd/system/theta-agent.service ]` — one of several places a unit can live. A unit under `/lib/systemd` or `/usr/lib/systemd`, or one whose file had been deleted while the service kept running, left the check at "not installed", so the agent was never stopped and `mv -f` went over the live binary. It now asks systemd (`systemctl cat` / `is-active`) rather than the filesystem, gives the stop a bounded 15s and then kills the unit rather than waiting out systemd's 90s default, and finds anything else still executing the binary — a hand-started `theta-agent run`, a leftover from a removed unit — by resolving `/proc/<pid>/exe` rather than matching a process name.

- **A service registered on a host never reported its status.** `theta-agent register systemd <unit>` runs in its **own** process: it writes the service into `agent.yml` and notifies the Directory over a one-shot socket. The daemon — the thing that actually sends telemetry — held its configuration in memory and had no reason to read the file again, so `services:` on the wire stayed as it was at startup. The Directory duly created the service resource from the registration frame and then received no status sample for it, indefinitely: a resource in the tree with permanently empty live status. The daemon now re-reads `agent.yml` before each telemetry frame when it has changed on disk (size + mtime), which also picks up `config-set` and hand edits. A half-written or invalid file leaves the running configuration alone.

- **Every service subtype was sent to `systemctl`.** Restarting a docker container targeted a unit that does not exist, and the failure surfaced as an unexplained non-zero exit rather than as anything an operator could act on.

- **The `systemd_action` verb was passed straight through to an argv.** It is an allowlist now — `start`, `stop`, `restart`, `reload`, `status` — refused before anything runs. Signature verification made an arbitrary value hard to reach; hard to reach is not closed. `reload` is refused for containers, which have no equivalent: quietly substituting a restart would be a surprising thing to do to a running service.

### Documentation
- `PROTOCOL.md` §4.5 documents `systemd_action`, which was a live command with no documentation at all; §3.5 records that the daemon re-reads `agent.yml` before each telemetry frame.
- `INSTALL.md` gains a **Re-running the installer** section covering upgrade, re-pointing and re-keying.

## [v2.13.0] - 2026-08-24

### Added
- **`theta-agent verify`** — check that this host's configuration and key material are usable, without changing anything. Confirms `agent.yml` parses, `server_url` is a URL with a host, a credential is present, the Directory's `public_key` decodes to a 32-byte Ed25519 key, and the WireGuard private key (if generated) is a well-formed 32-byte Curve25519 key with sane permissions. Exits non-zero on anything fatal, so it can gate a script — `install.sh` now runs it after writing configuration. A `public_key` that does not decode used to produce an agent that started, connected, and then rejected every signed command, visible only in the journal on a host the operator had just been told installed successfully.
- **Man page.** `man theta-agent` documents every command, plus the files it owns. Generated by the binary itself (`theta-agent help --man`) from the same registry that backs the interactive help, so the two cannot describe different CLIs. `install.sh` writes it to `/usr/share/man/man8`.
- **`--tray` / `--no-tray`** on `install.sh`, overriding the automatic desktop detection below.

### Fixed
- **`theta-agent <command> help` printed the error message, not documentation.** `theta-agent register help` answered with `[!] usage: theta-agent <register|unregister> <type> <name>` — nothing about what the types mean, what appears in the Directory, or how to undo it. Help is now hierarchical: `help`, `help <command>`, `<command> help`, `--help` and `-h` all reach the command's own documentation, and the top-level list is one line per command with the detail behind `help <command>`.
- **Four hand-maintained command lists had drifted.** `printUsage()`, the two embedded completion scripts, and the two files under `completions/` were separate copies — `config-set` and `discover` were missing from both files under `completions/`, so neither ever completed, and nothing described `run`. All of them are generated from one registry now, with a test holding the checked-in files to it.
- **The installer replaced the agent binary while the old one was still running.** On Linux the running process stays on the previous inode, so the host kept running the old agent until something restarted it — an upgrade that reported success and changed nothing. The service is now stopped first (and refused outright if it will not stop), per-user tray units are stopped so none holds a stale IPC connection, and the service is restarted afterwards only if it was running to begin with — an operator who had deliberately stopped the agent should not find it running again because they installed a newer build.
- **The installer put a desktop tray on every host, headless servers included** — a systray binary, a `graphical-session.target` user unit that can never activate, and a line in the log promising it "will start at the next desktop login". Detection now looks for a live graphical logind session, an enabled display manager, installed session definitions under `/usr/share/{x,wayland}sessions`, or a live X socket; any one is sufficient.

  `systemctl get-default` is deliberately **not** one of the signals, despite looking like the authoritative answer. Measured on two real headless theta-suite servers, both reported `graphical.target` while having no display manager, no session definitions and no X socket — plenty of server images ship that default, and trusting it would have called every one of those hosts a desktop.
- A tray download that failed used to pass in silence, leaving a desktop with no tray and no explanation.

## [v2.12.0] - 2026-08-24

### Fixed
- **Local discovery could break TLS for the entire machine.** When the site's gateway announces itself over mDNS, the agent repoints the directory's hostname at the announced LAN address in the platform hosts file. It never checked that the LAN address actually serves a certificate valid for that name — and where TLS terminates somewhere the LAN address is not behind (a wildcard cert on a border reverse proxy, a tunnel provider, a corporate ingress), it does not. The suite's own OpenResty data plane answers any SNI it has not issued for with its self-signed `sni-support-required-for-valid-ssl` fallback, so the override turned a working public path into a hard TLS failure — and because `/etc/hosts` is system-wide, it broke the browser, `curl` and everything else on the host, not just the agent.

  The override is now verified before it is committed: a full handshake against the discovered address, system trust store, SNI set to the real hostname — the same verification an ordinary client will do a moment later. It is re-checked on every poll and reverted if it stops holding, so an expired or rotated certificate no longer leaves a machine-wide breakage behind. An internal CA in the system trust store passes, which is the case this is meant to allow; a self-signed fallback does not, which is the case that broke. A plain-`http` directory is exempt — there is no certificate to break.

- **A stale hosts block survived every restart.** The managed block outlives the process that wrote it, and the "already resolves to the discovered address, no override needed" shortcut reads it back through the resolver — so the agent compared its own previous answer against itself, concluded there was nothing to do, and left the block in place permanently. A block written by an older version therefore could not be cleared by upgrading. Discovery now clears any block it finds at startup and re-derives it from real DNS.

- **An agent sitting on its own site's LAN reported "away from home".** Reachability-based detection (v2.11.0) only ever probed an endpoint it could tell was home-only, and it decided that from the *literal*: a private address, or a LAN endpoint the Directory had pushed. Neither is present in a normal deployment — the directory is named by a public FQDN, and a site with no `dnsHost` recorded sends no LAN endpoint — so no endpoint was ever probed, `site_public_ip` was unset, and detection fell straight through to "assume away" once a minute, forever. Auto-VPN dutifully brought a tunnel up on the home LAN.

  Local discovery had the answer the whole time and was throwing it away. mDNS is link-local by construction — multicast does not cross routers or VLANs — so "the site answered on this link" *is* "I am on the site's LAN", needing no address comparison, no probe and no assumption about how the site is addressed. That sighting is now the primary signal, recorded on every discovery poll and trusted only while fresh, so a disabled or wedged discovery loop falls through to the weaker signals instead of answering from a stale reading. Endpoint probing also now resolves names rather than only inspecting literals, so split-horizon DNS — or discovery's own hosts override — counts as the home signal it plainly is.

- **Mesh enrolment ran once, with the wrong credential, and never again.** A self-enrolling host dials the WebSocket with its **join key** and is issued its real auth token over that same connection moments later. Enrolment fired on connect with a config snapshot taken before the dial, and `/api/v1/agent/mesh/enroll` authenticates agents by their issued token and rejects a join key outright — so the one and only attempt returned 401 roughly a second before the credential that would have worked was written to `agent.yml`. With the connection then staying up for days, the device never enrolled at all: no mesh row, nothing in jump-host's device list, and no config to push.

  Enrolment now reads the live config on each attempt rather than a snapshot (retrying a captured join key would just resend the credential that cannot work), waits for the auth token instead of spending its attempt on the join key, and retries a rejection. A `404`/`501` still stops immediately — a Directory without the endpoint will not grow one mid-connection.

## [v2.11.1] - 2026-08-24

### Fixed
- **v2.11.0 shipped without any Windows artifacts.** A test added in that release asserted the WireGuard key file's Unix mode (`0600`) unconditionally. Windows has no POSIX mode bits — Go reports `0666` for any file it created, whatever mode `WriteFile` was given — so the assertion failed on the Windows build job, which runs `go test` before compiling the installer. The release published its Linux binaries and then stopped: no `theta-agent-*-windows-amd64-setup.exe`, no Windows agent, tray or helper executables.

  The check is now POSIX-only, matching the guard `config_test.go` already used for exactly this reason. On Windows the key's confidentiality comes from the ACL the installer sets on `%ProgramData%\Theta42`, not from mode bits.

  No code changed — v2.11.0's binaries are correct, they were simply never built. Anyone who installed on Linux from v2.11.0 is unaffected; Windows installs pointing at `releases/latest` were broken until this release.

## [v2.11.0] - 2026-08-24

### Added
- **The agent has a WireGuard identity of its own.** It generates a Curve25519 keypair (RFC 7748 clamping, as `wg genkey` does) on first connect, keeps the private half at `/etc/theta42/wg_private.key` — `0600`, root only; `%ProgramData%\Theta42\wg\private.key` on Windows — and registers only the **public** half with the Directory. Stdlib `crypto/ecdh`, so no new module dependency and nothing to keep in step with the pinned Go version.
- **Mesh self-enrolment.** `POST /api/v1/agent/mesh/enroll` on every connect, idempotent by agent id, so an installed agent appears as a device in the Directory and on its site gateway with nothing copied by hand — and reconnecting converges on one device row rather than exhausting the site's address pool.
- **Internet-exit picker in the tray.** A submenu listing every exit the device may use, plus local breakout, ticked to match what the Directory actually holds. Backed by `GET /api/v1/agent/mesh/exits` and `PUT /api/v1/agent/mesh/exit`; the Directory pushes the re-rendered peer config straight back down the WSS channel, so a change takes effect without visiting the web UI. The Directory had computed this set "so the UI and the agent tray render the same set" since the feature shipped — the tray half did not exist until now.
- `theta-agent config-set` now appears in `--help` and in both shell completions. `discover` was missing from the completions too.

### Fixed
- **"Auto-connect VPN when away" did nothing — two independent causes, either fatal on its own.**
  - The whole auto-VPN path is gated on `capabilities.wireguard`, and the installer never wrote that key, so it was false by omission rather than by anyone's decision. The field is now a pointer: **absent means enabled**, so an older `agent.yml` that never mentioned it gains the capability on upgrade, while an explicit `wireguard: false` is still honoured.
  - "Away" could never happen. `computeIsHome` returned true whenever the home public IP was unknown, and `site_public_ip` — the only thing that set it — appeared exactly once in the entire suite: the line here that *reads* it. Nothing ever sent it, so every agent believed it was permanently at home.
- **Home detection rewritten around reachability** (`home_reach.go`). The primary signal is a TCP probe of the site's resolver at its **physical** LAN address, which only answers on that LAN; the public-IP comparison is kept as a fallback but is wrong under CGNAT (unrelated sites share an egress address) and at multi-WAN sites. With no signal at all the agent now assumes **away**: a false "home" silently disables auto-VPN, while a false "away" only costs a tunnel.
- **The tray icon carried a second, identical copy of the broken rule**, so it showed green "Home" forever as well. `isHome` is computed once and passed in — one implementation instead of two that can drift.
- **A pushed WireGuard config could never come up.** The Directory renders an agent-owned device's config with `PrivateKey = <generated on this device>`, on the stated assumption that the agent "completes it with the key it already holds" — but no agent held one, so the placeholder reached `wg-quick` verbatim. The agent now substitutes its own key, and only touches the key file when the placeholder is actually present, so a fully rendered admin config passes through untouched.

### Documentation
- `PROTOCOL.md` → **v1.3.0** (additive; no coordinated upgrade needed). `wireguard_apply`, `wireguard_remove`, `desktop_control` and `shutdown` were live signed commands that had **never been documented**. Added those, the private-key placeholder contract (§4.3), desktop control via logind and its Wayland caveat (§4.4), the mesh REST endpoints (§6), and the tray IPC protocol (§7), which had no documentation anywhere.
- `README.md`: the capability matrix was missing **both** `wireguard` and `service_registration`. New Desktop tray and Mesh membership sections.
- `INSTALL.md`: merge-not-overwrite on re-install, the systemd user unit for the tray, and a note to back up `wg_private.key` alongside `agent.yml`.
- `DESIGN-WINDOWS.md` §5 said "Agent side — to build". It is built; the original sketch never said where the client private key came from.

### Tests
- 30 new tests. `wg_enroll.go` — the code that talks to the Directory — had none; it now has 10 against an `httptest` server, including one asserting the enrolment request **never carries the private key**, which is the promise that lets the Directory say it does not store them.
- Tray IPC contract tests pinning the wire field names. The tray is a separate binary with its own copy of `TrayStatus`/`TrayCommand`, so a field renamed on one side and not the other fails silently — the JSON simply does not decode.

## [v2.10.0] - 2026-08-23

### Added
- **`theta-agent config-set key=value ...`** merges values into `agent.yml` in place: it replaces keys that exist, appends keys that do not, preserves comments and nested blocks, and validates the result parses before replacing the file. It refuses a key that exists only nested (e.g. `reboot` under `capabilities`) rather than lifting it flush-left, which would silently drop the capability while still producing valid YAML.

### Fixed
- **Re-installing no longer requires deleting `agent.yml` first.** `install.sh` merged new settings with `sed -i "s|^key:.*|key: value|"` per key, which only substitutes a key that is **already present**. A config that never had `join_key`/`public_key` silently dropped them — the exact "repairing a config that never had one" case the code claimed to handle. The installer now shells out to `config-set`, which appends what is missing.
- **"Open Config" did nothing on Linux and Windows.** The tray sent an `open_config` IPC command and the *daemon* ran `xdg-open`/`explorer` — but the daemon is a root systemd service with no `DISPLAY` or session bus on Linux, and a SYSTEM service in **session 0** on Windows, which is isolated from the interactive desktop. Neither can put a window on screen. The tray now opens the file itself from the new `TrayStatus.ConfigPath`, running inside the session that owns the display. The daemon's handler remains only to log a clear message for older tray binaries, and its errors are no longer discarded.
- **The Linux installer left the machine with no tray until the next login.** It wrote only `/etc/xdg/autostart/theta-agent-tray.desktop`, which fires at desktop login — and over SSH there is no session to fire it at all. Replaced with a systemd **user** unit: `systemctl --global enable` for future sessions, plus starting it in the graphical sessions that already exist. Sessions come from `loginctl` rather than a guess at `DISPLAY`, users who already have a tray are skipped, and the old autostart file is removed so the two cannot both launch.
- **Desktop Session & Power Controls did nothing on Linux.** `DesktopControl` shelled out to `DISPLAY=:0 xset` and `xdg-screensaver`, which cannot work from this daemon: as root it has neither the user's `XAUTHORITY` nor any display at all under Wayland, the default on current GNOME and KDE. It also called `loginctl terminate-session` **with no session ID** — invalid usage that always failed into a `pkill -f session-child` fallback matching nothing. Everything now goes through logind, which is display-server agnostic: lock and logout resolve real session IDs and act on each, `display_off` runs `xset` as the session's own user against that session's real display and says so when it locks instead under Wayland, and failures are reported rather than masked — so the Directory stops showing success for work that never happened.
- **A just-restarted service reported an unknown uptime.** `processUptime` returned `now - startUnix` only when `now > startUnix`, so a process younger than one second fell through to the same `return 0` used for "could not determine". Now `>=`. This also fixed `TestProbeProcess`, which raced the second boundary and failed roughly two runs in three.
- **meta: `AgentVersion` now matches the release tag.** The constant still read `v2.8.1` at tag `v2.9.1`, so every agent under-reported its version in telemetry and in the Directory's host list. Now `v2.10.0`.

### Tests
- 15 new tests where there were none: 7 for `DesktopControl` (asserting it does *not* reach for `xset`/`DISPLAY=:0` under Wayland and does not fall back to `pkill`) and 8 for the config merge (missing-key append, comment/nesting preservation, unquoted booleans, nested-key refusal).

## [v2.9.1] - 2026-08-23

### Added
- **The installer now always bundles the current WireGuard for Windows
  release.** `setup-build-env.ps1` resolves the latest amd64 MSI from
  download.wireguard.com on every build (upstream keeps only the current
  version there), verifies its Authenticode signature against WireGuard's own
  certificate (they publish no hash files), computes the sha256, and re-pins
  it into vendor-manifest.json so repeat/offline builds stay reproducible and
  tamper-checked. The MSI filename flows into installer.iss via
  `/DWireGuardMsi=`; upstream fetch failures fall back to the previously
  pinned version instead of breaking the build. First run picked up
  wireguard-amd64-1.1.msi (the pin had sat at 0.5.3 since 2024).

### Fixed
- **`install-service` could not upgrade an existing registration ("The
  parameter is incorrect").** `mgr.Service.UpdateConfig` passes
  `Config.ServiceType` to ChangeServiceConfig verbatim -- unlike CreateService
  it has no zero-value defaulting, and 0 is not SERVICE_NO_CHANGE but an
  invalid service type. Every upgrade therefore failed before it could rewrite
  ImagePath or restart the daemon, silently (the [Run] step ignores exit
  codes). The config now sets ServiceType/ErrorControl explicitly alongside
  StartType.
- **The Windows service died instantly on every start -- the daemon never ran
  at all.** `CreateService` passed `"is", "auto"` as binary arguments,
  cargo-culted from the x/sys/windows/svc/mgr doc example (where they are
  arguments to *that example's* binary). SCM baked them into ImagePath, and
  `runAgent` treats any positional argument as a config-file path, so the
  daemon started with config path `is`, failed, and exited before binding the
  tray IPC socket or dialing the Directory: red tray, "daemon socket not
  available", host absent from the fleet. Fixed three ways: no more stray
  arguments at creation; an explicit positional argument is only honored when
  it actually exists on disk; and upgrades rewrite ImagePath so previously
  broken installs are repaired on the spot. Service startup errors now also go
  to `%ProgramData%\Theta42\agent.log` (a service has no stderr), and
  `install-service` waits for RUNNING and warns loudly instead of exiting
  while the daemon is silently dying.
- **The Windows installer's "get a join key" flow never actually captured the
  key.** The loopback listener's request-line regex was written with C-style
  escapes (`^\\w+\\s+...`) inside a PowerShell string -- but PowerShell does
  not process backslash escapes, so the regex demanded a *literal* backslash
  and never matched a real request. Every callback returned an empty join key,
  the installer silently pre-filled nothing, and the installed agent sat with
  blank credentials retrying forever (red tray, host never appears in the
  Directory). The listener also now tolerates browsers' speculative/preconnect
  sockets (requests without a key get a 400 and it keeps listening) and gives
  up after 110s instead of hanging forever.
- **Upgrading the Windows agent failed to replace a running tray binary.**
  The installer never stopped the tray or the theta-agent service, so both exe
  images stayed locked during file copy. `PrepareToInstall` now kills the tray
  and stops the service (waiting for SCM to report STOPPED) before files are
  replaced, and `install-service` upgrades an existing registration in place
  (stop -> update config -> start) instead of early-returning and leaving the
  old daemon running.
- **Upgrades wiped the machine's enrollment.** `agent.yml` was rewritten on
  every install run with blank `auth_token` / `public_key`, orphaning the
  issued token (only its hash lives on the server). The installer now carries
  the existing `server_url`, `auth_token`, `public_key` and `join_key` across
  an upgrade unless new credentials are explicitly supplied.
- **mDNS discovery did not work from the Windows installer.** The wizard's
  hand-rolled raw-UDP query is gone; the "Discover local Directory" button now
  runs the bundled agent's own hardened browse (`theta-agent discover
  --urls-only`, incl. the IPv6-disabled Query workaround), and a narrow,
  program-scoped Windows Firewall allow rule (inbound UDP 5353 for the agent
  binary) is added for the browse and removed afterwards. A matching permanent
  rule is installed for the agent itself so runtime local-discovery works
  behind the default firewall posture; both rules are removed on uninstall.

## [v2.9.0] - 2026-08-22

### Added
- **White-labeling for the Windows logon tile.** New `credential_provider_name`
  in `agent.yml` (and a `/CP_NAME=` installer parameter) replaces the stock
  "OpenCredential <version>" text under the credential-provider tile on the
  Windows logon screen. The provider is located via its `InprocServer32` DLL
  path, branding is re-applied after every OpenCredential seed (the vendor
  installer resets the registration on upgrade), and failures are logged but
  never block logon. See `docs/WHITE_LABELING.md`; `credential_provider_logo`
  is reserved until the provider ships a configurable bitmap.
- **mDNS auto-discovery in the Windows installer wizard.** New "Discover local
  Directory (mDNS)..." button on the connection page browses
  `_theta-suite._tcp.local` (same announcement theta-gateway publishes for
  agent local discovery) and pre-fills the Directory URL from its TXT
  `directoryHost` — parity with what `install.sh` has done on Linux.

### Fixed
- **`theta-agent update` no longer fails on Windows.** The CLI self-update path
  used a plain rename over the running service exe, which Windows locks; it now
  stages `<self>.new` and hands the swap to the detached session helper (the
  same flow remote `update_binary` already used). Unix keeps the direct rename.
- **Installer no longer produces double-slash URLs.** A Directory URL pasted
  with a trailing slash (`https://sso.example.com/`) made the "Log in to the
  Directory" button open `https://sso.example.com//install-agent/authorize?...`,
  which some deployments reject. All URL handling in the wizard and in the
  written `agent.yml` now strips trailing slashes.

## [2.8.3] - 2026-08-22
- Added docs/KNOWN_ISSUES.md for multi-site known limits and tradeoffs.

# Changelog

All notable changes to the `theta-agent` daemon will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v2.8.2] - 2026-08-18

### Added
- **`local_discovery` is now configurable in `agent.yml`.** Added
  `local_discovery: true` (default) to `agent.yml.example` and `Config` in
  `config.go`. Set to `false` to disable the passive mDNS listener and leave
  `/etc/hosts` untouched.

### Fixed
- **Local-discovery no longer overrides `/etc/hosts` when normal DNS already
  resolves the server to the LAN IP.** Previously the daemon wrote the managed
  hosts block unconditionally on every mDNS announcement, even when the
  discovered IP matched what DNS already returned. It now checks the current
  resolution first and only overrides when the IP actually differs, avoiding
  unnecessary edits and preserving any operator-managed entry.

## [v2.8.1] - 2026-08-13

### Fixed
- **Windows release binaries are now actually Authenticode-signed.**
  `release.yml`'s signing step had two bugs that meant it silently never ran
  on any release regardless of whether Azure credentials existed: the `if:`
  guard checked a job `env` var that was never populated from the secret,
  and the action itself (`trusted-signing-action`) has been renamed
  `azure/artifact-signing-action@v2` with an updated input schema. It also
  requires a Windows runner specifically — the job ran on `ubuntu-latest`,
  which fails deep inside the action's PowerShell with an opaque
  `Get-PackageInfo` error rather than a clear "wrong OS" message. Set up the
  Azure Artifact Signing account, certificate profile, and GitHub OIDC
  federation (a GitHub `azure-signing` environment, since Azure federated
  credentials require an exact subject match with no wildcards and can't
  match "any tag"), and end-to-end verified the full chain signs a real
  Windows PE with `Get-AuthenticodeSignature` reporting `Status: Valid`
  before wiring it into this release.

## [v2.8.0] - 2026-08-13

### Added
- **`theta-agent discover`**: browses `_theta-suite._tcp` on the local
  network and lists every distinct site announced (site slug, directory
  URL, version). Read-only — never writes `agent.yml` and is never acted on
  by the agent daemon itself; a human (or `install.sh`) decides what to do
  with the result. `--urls-only` prints just `https://<directoryHost>`, one
  per line; `--json` prints the full announcement list.
- **`install.sh` auto-discovers `--url`** when `--join-key` is given without
  it: exactly one site found on the LAN → used automatically; zero or
  multiple → the operator is told to pass `--url` explicitly rather than
  guessing. `--token` enrollment still requires `--url` explicitly.
  Deliberately scoped to a *fresh, unenrolled* agent only — mDNS is
  unauthenticated, so this only ever changes which site an admin is offered
  to enroll a brand-new host against, never which directory an
  already-enrolled agent talks to (see AGENT_LOCAL_DISCOVERY_SPEC.md for why
  that's a separate, harder problem left deliberately unbuilt).

## [v2.7.0] - 2026-08-13

### Fixed
- **mDNS local-discovery could route to a Docker bridge IP instead of the
  directory's real LAN address.** The announcer side (`theta-gateway`'s
  `mdns_announce.js`) had the same class of bug just fixed in this agent's
  own telemetry: the underlying mDNS library answers with an address record
  built from *every* local interface with no filtering, so on the announcing
  host (which also runs Docker) the response could resolve to a
  `docker0`/`br-*` bridge gateway address (e.g. `172.18.0.1`) instead of the
  real LAN IP — reproduced live: "announced locally at 172.18.0.1 ... failed
  to pin a direct host route: no local interface contains 172.18.0.1".

### Added
- **The agent now prefers an explicit `directoryAddr` TXT field over the raw
  mDNS response address.** The announcer computes `directoryAddr` from its
  own filtered (non-virtual) interfaces and includes it in the
  `_theta-suite._tcp` TXT record alongside a new `directoryHost`, `site`, and
  `version` field. When an announcement's `directoryHost` matches the
  hostname this agent connects to, its `directoryAddr` host is used instead
  of the mDNS response's own address — correct even if a future mDNS library
  version regresses the announcer-side interface filter. The site name and
  suite version are logged when discovered, laying the groundwork for a
  roaming agent (e.g. a laptop moving between sites) or a fresh install to
  identify which site's directory it's physically near.

## [v2.6.1] - 2026-08-13

### Fixed
- **A host's reported IP could be a Docker/Podman bridge address instead of
  its real LAN IP.** `ip_addresses` was built from `net.InterfaceAddrs()`,
  which flattens every interface's addresses together with no filtering —
  `docker0`, `br-*`, `veth*`, `cni*`, `podman0`, etc. all contributed, and Go
  gives no ordering guarantee that puts the real NIC first. The directory
  takes `ip_addresses[0]` as a host's address, so on a Docker/Podman host
  this could surface an unreachable `172.17/18.x.x` bridge-gateway address
  instead of the host's actual address. Interfaces matching known
  container/VM bridge prefixes are now skipped when collecting IPs.

## [v2.6.0] - 2026-08-12

### Added
- **Register and monitor services of many types.** `theta-agent register <type>
  <name>` / `theta-agent unregister <type> <name>` now supports `systemd`,
  `docker`, `podman`, `process`, `systemd-timer`, `cron`, `lxc`, and
  `kvm`/`libvirt`. The agent persists each registration in `agent.yml`
  (with its subtype), reports per-service status and resource usage in the 30s
  telemetry stream, and pushes a signed `register_service`/`unregister_service`
  frame over the agent WebSocket so the directory creates or removes the child
  service resource under the host immediately.
- **Per-service rich metrics.** The telemetry `services` array now carries CPU%,
  memory, restart count and uptime for each registered service, plus
  schedule-aware fields (`next_run`, `last_run`, `triggered_count`) for
  `systemd-timer` and `cron`, and VM `status` for `lxc`/`kvm`/`libvirt`.
- **Cron schedule parser.** A real five-field cron parser (`*`, lists, ranges,
  steps, named tokens `JAN`/`SUN`, and the day-of-month/day-of-week OR rule)
  computes next/last fire times instead of only reporting "configured".
- **`process` subtype reads `/proc` directly** — no external tool — so any
  process not under an init system can be tracked.
- **Shell tab-completion** for every service type (bash + zsh), installed by
  `install.sh` or `theta-agent install-completions`; `completions/` scripts are
  shipped as release artifacts.

### Changed
- `agent.yml` `services:` entries may be written as objects
  (`- name: nginx` / `subtype: systemd`); the plain scalar form still loads
  (treated as `systemd`) for backwards compatibility.

## [v2.5.1] - 2026-08-12

### Changed
- **Release workflow publishes per-platform and independently** — `create-release`
  shells out the tag's GitHub release first (no build dependencies), then
  `publish-linux` (agent + tray for linux) and `publish-windows` (agent, tray,
  helper, installer, Azure-signing) each attach only their own artifacts,
  gated on their own builds. A Linux build failure can no longer hold up the
  Windows installer, or vice versa. SHA256SUMS is generated best-effort
  afterwards over the signed files.

## [v2.5.0] - 2026-08-12

### Added
- **LDAP byte-pump tunnel (`ldap_tunnel` capability + `ldap_socket` config).**
  The agent serves a local LDAP socket (default `/run/theta/ldap.sock`,
  root:theta `0660`) and relays raw LDAP bytes to the SSO over the WSS channel;
  the SSO pipes them into its real OpenLDAP and returns the response. The agent
  never parses LDAP. Point SSSD at it with
  `ldap_uri = ldapi://%2frun%2ftheta%2fldap.sock`.
- **`safeWriter`** — serializes WebSocket writes (Gorilla allows only one
  concurrent writer; telemetry, heartbeat, the LDAP tunnel and command
  responses all write to the same socket, and concurrent writes corrupt the
  stream). On WSS loss the agent closes local socket connections so SSSD falls
  back to its local cache.
- **Secrets engine (`secrets` capability + `secrets` config).** Renders local
  templates embedding OpenBao secrets (`{{ bao "secret/data/nodes/<id>/<name>#<key>" }}`),
  fetching values from the SSO (the agent never holds a Vault token), rendering
  each target atomically at `0600`, and running the configured reload. Triggered
  by a signed `render_secrets` command.
- **Capability reporting.** The agent reports its enabled capabilities in its
  `discovery` frame; the SSO stores them and the Directory UI shows them as
  badges on the host's Metrics tab.
- **IAM engine (`iam` capability).** The SSO pushes node-scoped identity config
  as a signed `iam_apply` command; the agent verifies the Ed25519 signature
  (fail-closed) and applies it locally: sudo rules (`/etc/sudoers.d/theta-iam-<node_id>`,
  validated with `visudo -c`), SSH keys (`AuthorizedKeysCommand`), access
  control (`/etc/security/access.conf`), and revocation (flush SSSD cache with
  `sss_cache -E`, drop sessions with `pkill -u`).

### Fixed
- **Re-running the installer with a new join key no longer silently drops it.**
  When `/etc/theta42/agent.yml` already existed, the `--url`/`--token`/
  `--join-key`/`--public-key` arguments were discarded entirely, so a host
  whose config was missing its credential (or that was re-provisioned with a
  fresh key) stayed unauthenticated forever — the agent logged "No
  auth_token or join_key in agent.yml" and retried in 5 minutes. The
  installer now merges exactly the lines the operator supplied into the
  existing config, leaving everything else untouched.
- **Linux tray companion shipped for the first time.** `install.sh` installs
  `theta-agent-tray-linux-*` on desktops, but no release ever contained one —
  the download 404'd silently (`2>/dev/null`) and no tray icon appeared. The
  release workflow now builds `theta-agent-tray-linux-amd64` and
  `-linux-arm64` (`CGO_ENABLED=0`, its Linux backend is DBus), and the
  installer's tray arch detection no longer hardcodes amd64.

## [v2.4.0] - 2026-08-11

### Added
- **"Log in to the Directory and get a join key..." on the wizard's connection page** — the old "open the page" button is now an OAuth-style flow: the installer starts a loopback listener, opens the Directory's `/install-agent/authorize` page, and when the logged-in admin is granted a join key, the Directory redirects back and the installer pre-fills the Server URL + Join Key fields automatically. (Directory side: `/install-agent/authorize` in theta-directory.)

### Changed
- **Local discovery is now always on** — `prefer_local_directory` was removed from the config (and the wizard); the agent always watches for a local `_theta-suite._tcp` announcement and only ever acts when it fronts the agent's own `server_url` host. The "Use local discovery" wizard checkbox was removed.
- The connection page's feature description no longer mentions a discovery toggle.

## [v2.3.0] - 2026-08-10

### Added
- **Windows directory logon (OpenCredential)** — LDAP-backed sign-in is now real and *directory-driven*. The agent advertises `capabilities.configure_ldap`; the Directory pushes its own LDAP settings (it already does for Linux SSSD, derived from `conf.stack.ldapBaseDn`), and on Windows the agent parses the base DN from that push, persists it to `agent.yml`, and seeds the OpenCredential credential provider's registry config (`HKLM\SOFTWARE\OpenCredential3`): the LDAP plugin authenticates a directory user by simple-bind as `uid=<user>,ou=people,<base>` on the agent's loopback tunnel (`127.0.0.1:389`) and acts as the gateway, so members of `ldap_admin_group` (default `admins`) are granted local `Administrators`; the LocalMachine plugin stays enabled as a fallback so a local admin can never be locked out. No LDAP details are typed at install time — they come from the Directory. `configure-login` remains as a manual re-seed tool.
- **Installer wizard** now asks two plain questions on the connection page (Directory URL + join key already existed): **"Allow sign in on this computer with Directory accounts"** (`capabilities.configure_ldap`) and **"Use local discovery to find a Directory on this network"** (`prefer_local_directory`, the mDNS/layer-2 path), plus a clean options page (telemetry, WireGuard, remote reboot). Silent mode gets matching params (`/SSO_LOGON`, `/LOCAL_DISCOVERY`, `/TELEMETRY`, `/WIREGUARD`, `/REBOOT`).

### Fixed
- **Installer wrote an invalid `desktop_helper` path.** `desktop_helper: "C:\Program Files\Theta42\theta-agent-helper-windows-amd64.exe"` is not valid YAML (`\T` isn't an escape), so an installer-written `agent.yml` would fail to load and the service would crash-loop. Backslashes are now escaped.
- **Windows discovery/telemetry reported a bogus Unix disk and no logged-in user.** `collectDiskItems` filtered on `/dev/` device prefixes — every Windows drive (`C:`) was skipped, leaving the `/ /` fallback — and `collectLoggedUsers` only knew the Linux `loginctl`/`who`/utmp paths, so the list stayed empty on Windows. Both moved to platform files (`telemetry_collect_linux.go` / `telemetry_collect_windows.go`): Windows now enumerates logical drives (`C:`, NTFS with real usage, optical drives skipped) and lists logged-in users via the WTS API (`wtsapi32`), which is always present — `query.exe` was rejected because it's an RDS tool that doesn't ship on all Windows editions. Verified live: the Directory now shows `wmant` logged in and `C:` with real disk figures.

### Changed
- **New tray icon set** (`cmd/icon-gen`, generated `cmd/theta-agent-tray/icons.go`) — the state badges (Red/Yellow/Green/Blue) are now a rounded-square badge with a subtle vertical gradient and a crisp white theta glyph, rendered at 256px with 4x4 supersampling instead of the old flat 48px circle. Windows gets a proper multi-size ICO (16/24/32/48/64/128/256) built with an exact box filter (was nearest-neighbour over three sizes), so the tray/taskbar icon is sharp at every DPI.
- **Start menu / installer icon** — `installer/windows/theta-agent.ico` (multi-size, Blue badge) is bundled by the installer and used for the Start menu "Theta Agent Tray" shortcut, the setup.exe's own icon (`SetupIconFile`), and the uninstaller's display icon.
- Removed the dead duplicate icon byte arrays in the root package's `tray_icons.go` (nothing referenced them; the tray binary carries its own copy).

## [v2.2.0] - 2026-08-10

### Added
- **Windows mDNS local-discovery** (`hosts_override_windows.go`) — completes the Linux mechanism from v2.1.2 on Windows. The hosts override now runs on Windows: `%SystemRoot%\System32\drivers\etc\hosts` (reachable because the agent runs as a SYSTEM service), CRLF-aware read/write, and `ipconfig /flushdns` after every change so the override takes effect promptly despite the Windows DNS Client cache. Verified by the Windows CI leg, which now runs the real Windows hosts path against a temp file instead of skipping.
- **Local route pinning** (`local_route.go`, `local_route_windows.go`, `local_route_unix.go`) — the hosts override only fixes *name resolution*; the packet path is decided by the routing table. If the agent's WireGuard mesh tunnel is up with `AllowedIPs` covering the LAN subnet (or a full-tunnel `0.0.0.0/0`), the tunnel route would swallow the direct connection to the discovered LAN IP. Discovery now also pins a `/32` host route for the discovered IP via the owning local interface (`route.exe add ... metric 1` on Windows, `ip route replace` on Linux) and drops it again on revert. This closes a real gap in the shipped Linux path too.
- **Prompt reconnect on discovery change** — an apply/revert now signals the WebSocket loop, which reconnects immediately (skipping its 5s backoff) so the new resolution/routing is picked up right away.

### Changed
- `hosts_override.go` split into shared rewrite logic plus platform files; `hosts_override_test.go` no longer skips on non-Linux and covers the CRLF/Windows write path.

## [v2.1.3] - 2026-08-10

### Fixed
- **v2.1.2's release build failed on the Windows CI leg.** `TestApplyHostsOverride_*` call `applyHostsOverride()`, which correctly refuses unconditionally on non-Linux — but the tests didn't skip themselves there, so `go test ./...` failed on the Windows build job. v2.1.2's actual code (the mDNS local-discovery feature itself) was never broken; only that release's CI run was. Tests now skip cleanly on non-Linux with a clear reason.

## [v2.1.2] - 2026-08-10

### Added
- **Linux mDNS local-discovery** (`local_discovery.go`, `hosts_override.go`) — when a `theta-gateway`/`theta-proxy` on the local network segment announces itself as fronting this agent's `server_url` host, the agent skips the relay/WAN path and talks to it directly. Opt-in via `prefer_local_directory` (off by default, since it changes host name resolution). Presence/absence of the mDNS announcement is the "on this LAN or not" signal — no separate network detection needed. Never touches TLS/certificate validation: this only ever changes *where* the agent connects, never *whether* it trusts what answers, so a spoofed rogue announcement produces a TLS failure, not a silent MITM.
- Companion piece to `theta-gateway`'s new mDNS announcer (`services/mdns_announce.js`, `theta-gateway` v2.1.0).

### Fixed (found via real two-container testing over live multicast, not by inspection)
- The naive `mdns.Lookup()` call requests both IPv4 and IPv6 by default; the underlying client sends the v4 query (which got a real, valid response, confirmed with a packet capture) and then the v6 query, and if the v6 send fails — no IPv6 route, common on plain v4 hosts/containers — the whole `Query()` call returns that error synchronously before the response-listening loop ever starts, silently discarding the already-received v4 response. Fixed by disabling IPv6 querying explicitly rather than depending on IPv6 being configured.
- The hosts-file writer used write-tmp-then-rename for atomicity; `/etc/hosts` is frequently a bind mount (every container runtime does this), and `rename()` onto a bind-mounted file fails with `EBUSY` — you cannot atomically replace a mountpoint. Switched to truncate-and-rewrite in place.

Windows/macOS local-discovery remain unbuilt — needs platform-native testing (hosts-file vs. stub-resolver tradeoff, elevation, DNS-cache behavior per OS) that wasn't available for this pass. See `theta-suite`'s `docs/AGENT_LOCAL_DISCOVERY_SPEC.md`.

## [v2.1.1] - 2026-08-10 (undocumented at the time; recorded retroactively)

### Fixed
- **Windows silent install** kept an empty `server_url`; the tray now actually starts after a silent install; self-update now uses GitHub releases instead of the prior mechanism.

## [v2.1.0] - 2026-08-10 (undocumented at the time; recorded retroactively)

### Added
- **Windows agent**: platform ops, Windows service wrapper, desktop helper, air-gap paths.
- **Windows WireGuard client**: auto-VPN (connect when away from home), IAM enrichment, tray integration.
- **Windows installer**: idempotent setup script, verified vendor manifest, GUI tray, Theta Directory branding, visible URL/join-key fields, service autostart.
- **CI**: builds every platform's binaries on GitHub and attaches them to releases; Windows PE files are signed (hash computed after signing, not before).

### Fixed
- Tray icon now loads correctly on Windows (PNG→ICO conversion was missing proper BMP entries).
- Tray companion supports Windows socket paths and always runs on Windows.

## [v2.0.1] - 2026-08-09

### Fixed
- **CLI version reporting**: Expose correct version string (`v2.0.0` / `AgentVersion`) dynamically via CLI command flags.
- **Secrets access for non-root users**: Configure `theta-secrets` and `theta` groups with appropriate directory permissions (`0750` / `0640` on `/etc/theta42/agent.yml`) to allow authorized non-root users to retrieve secrets.
- **Autostart Tray Icon Companion**: Install tray icon companion app and configure `/etc/xdg/autostart/theta-agent-tray.desktop` entry for desktop environments.

## [v2.0.0] - 2026-08-09

### Added
- **Full-Color Desktop System Tray Companion.** Built `theta-agent-tray` with full-color rasterized `theta42.svg` status badges (🔴 Disconnected, 🟡 Away/WAN, 🟢 Home LAN, 🔵 WireGuard Active) and Unix socket IPC.
- **Systemd Logind User Session Detection.** Updated `collectLoggedUsers()` to query `loginctl list-sessions --no-legend` so active Wayland/GDM/LightDM desktop sessions are captured.
- **Full Telemetry Field Preservation.** Preserved `logged_users` and `host_details` in periodic telemetry stream payloads.

## [v1.8.0] - 2026-08-08

### Added
- **Active Logged-in User Sessions.** Added `collectLoggedUsers()` gathering terminal sessions (`who` / `host.Users()`) reported in discovery and live telemetry payloads.
- **Full Physical Partition & Filesystem Collection.** Switched to `disk.Partitions(true)` to list all physical drives, ZFS pools, and mount points while filtering pseudo/virtual filesystems.
- **Desktop Control Operations.** Implemented `desktop_control` WebSocket actions supporting `lock_session` (`loginctl lock-sessions`), `logout_user` (`pkill -u <user>`), `display_off` (`xset dpms force off`), and `sleep_host` (`systemctl suspend`).
- **Binary Version Reporting.** Included `AgentVersion` (`v1.8.0`) in discovery and telemetry frames.

## [v1.7.0] - 2026-08-08

### Added
- **Multi-Architecture & Multi-OS Binaries.** Built cross-platform targets for Linux ARM (arm64, armv7), Windows (amd64, arm64), and macOS (Intel, Apple Silicon M1/M2/M3/M4).
- **Cross-Compilation Pipeline (`build_all.sh`).** Automated Go build toolchain generating static binaries for all 7 target platforms.
- **Installer OS & Architecture Auto-Detection.** Updated `install.sh` to auto-detect `uname -s` and `uname -m` to download matching release binaries.

### Fixed
- **Systemd & Docker Command Dispatching.** Handled systemd actions (`start`, `stop`, `restart`, `reload`) and Docker container metrics/actions cleanly across Linux distributions.

## [v1.6.0] - 2026-08-07

### Added
- **On-demand CLI Secret Fetching (`theta-agent get-secret <key>`).** Fetch raw secret values directly over TLS without writing plaintext files to disk. Supports `theta-agent get-secrets --env` (formatted for Systemd `EnvironmentFile`) and `theta-agent get-secrets --json`.
- **CLI Self-Update and Re-enrollment Commands.** Added `theta-agent update` and `theta-agent reinitialize [--join-key <key>]` CLI options with automated service restarts (`sssd`, `sshd`).
- **Zero-Trust LDAP WebSocket Tunnel (`ldap_tunnel`).** Auto-starts local `/run/theta/ldap.sock` and `127.0.0.1:3890` loopback listeners.
- **Dynamic Site Matching.** Auto-detects WAN IP for public site matching and discovery.

### Fixed
- **SSSD Socket Activation Exit Code 17.** Removed legacy `services` key in generated `sssd.conf` to satisfy modern systemd socket activation requirements.

## [v1.5.1] - 2026-08-06

### Fixed
- **Rebuilt the prebuilt `theta-agent-linux-amd64`.** theta-suite's `setup.sh` installs that committed binary rather than building from source, so a stale one means the fix in this repo never reaches the host. The v1.5.0 binary predated join-key support: an install would have written a `join_key` into `agent.yml` that the running agent did not understand, and it would have looped on `close 4001: Unauthorized`. (Same trap as the v1.3.0 heartbeat fix.)

## [v1.5.0] - 2026-08-06

Join-key enrollment (protocol v1.2.0 §1.1). Installing the agent with one key is now all it takes to add a host.

### Added
- **`join_key` config field.** Presented while `auth_token` is empty. The SSO exchanges it for this agent's own token and the public key it must pin, both delivered in the `config` frame; the agent writes them into `agent.yml` and blanks the join key. No value has to be copied between two machines by hand any more.
- `ConfigManager.PersistEnrollment` rewrites only the credential lines, line-based rather than a YAML round-trip, so operator comments, the capability matrix and formatting survive. Re-reads the file afterwards, so the new credential is live without a restart, and keeps the file at `0600`.
- `Config.Credential()` — the agent's own token when it has one, otherwise the join key.
- The connect URL carries `?hostname=`, so a self-enrolling host is named after itself instead of a generated placeholder.
- `install.sh --join-key`.

### Fixed
- The agent now refuses to connect (with a clear message and a long back-off) when it has neither an `auth_token` nor a `join_key`, rather than repeatedly presenting an empty credential.

## [v1.4.0] - 2026-08-05

Implements **Protocol v1.2.0**. See `PROTOCOL.md` §1.1, §5.1–5.3.

### Security
- **Fail-closed signature verification.** `verifySignature` returned `true` when no `public_key` was configured, logging "skipping signature verification". Combined with an installer that never wrote a `public_key`, that meant a default install would execute `reboot`, `service_restart`, `configure_ldap`, `arbitrary_bash` and `update_binary` **unverified** from anything that could reach its socket. An agent that cannot verify a high-risk command now refuses it.
- **The token must be issued by the server.** The SSO now rejects tokens it did not mint (close code `4001`). Agents carrying a token generated by the old browser-side installer will not connect until re-enrolled.

### Fixed
- **Canonicalization mismatch broke signatures for most real scripts.** Go's `encoding/json` escapes `<`, `>` and `&` by default; the server's `JSON.stringify` does not. Any payload containing them — an `arbitrary_bash` script using `>` redirection or `&&`, which is most of them — hashed differently on each side and failed verification. `canonicalize()` now uses `json.Encoder` with `SetEscapeHTML(false)` and trims the encoder's trailing newline.
- **Auth failures no longer hot-loop.** A rejected credential was retried every 5 seconds forever, flooding the SSO and its audit log. Close codes `4001`/`4003`/`4004` now back off for 5 minutes and log what to do about it.
- **The auth token no longer appears in logs.** The connect line logged the full URL, including `?token=...`. It now logs only host + path, and the token is URL-escaped.

### Added
- Close-code handling for the SSO's enrollment signals: `4001` unauthorized, `4002` superseded, `4003` revoked, `4004` token rotated.
- `install.sh --public-key <base64>`, written into the generated `agent.yml`. The installer warns loudly when no public key is configured, since such an agent can report telemetry but will refuse every high-risk command.
- Tests: fail-closed with no key, wrong key, payload tampered after signing, shell metacharacters (`>`, `&&`, `<`) round-tripping, and canonical-form equality with the server. `interop_check_test.go` verifies a signature produced by the live SSO against the agent's own verifier (skipped unless `INTEROP_FIXTURE` is set).

### Changed
- Existing tests no longer rely on verification being skipped; high-risk cases now sign with a real test key.
- `agent.yml.example`, `README.md`, `INSTALL.md`: enrollment is a prerequisite, and `public_key` is the base64 of the **raw 32-byte** Ed25519 key — not a PEM body. The previous documented example (`MCowBQYDK2VwAyEA...`) decodes to 44 bytes and would have been rejected.

## [v1.3.0] - 2026-08-04

### Fixed
- **Silently ignore `heartbeat_ack`** — the server replies to the agent's own periodic heartbeat with `heartbeat_ack`. The agent had no case for it, so it fell through to the unknown-command handler, logged `Unknown command type: heartbeat_ack` every minute, and answered with a spurious error response. Heartbeat acks are fire-and-forget; the agent now ignores them silently.

## [v1.2.0] - 2026-08-03

### Added
- **Protocol v1.1.0 Compliance**: Full alignment with `PROTOCOL.md` (v1.1.0) specification.
- **Ed25519 Cryptographic Verification**: Verification of Ed25519 Base64 signatures for high-risk C2 commands (`reboot`, `service_restart`, `configure_ldap`, `arbitrary_bash`, `update_binary`).
- **Enhanced Journal Log Fetcher (`fetch_logs`)**: Support for querying service-specific systemd logs (`service` parameter) with configurable line count (`lines` parameter).
- **Pure Go Self-Update Engine (`update_binary`)**: Replaced shell script execution with pure Go HTTP client fetching, SHA256 verification, atomic file replacement, and clean daemon restart.

### Fixed
- **Goroutine Leak Prevention**: Added `stopCh` lifecycle management to terminate background telemetry and heartbeat tickers upon WebSocket disconnection.
- **Dynamic Config Rerenders**: Resolved data races when toggling capabilities or reloading `agent.yml` via `reload_config`.
- **Config Path Uniformity**: Standardized canonical configuration file path across codebase, installer, and documentation to `/etc/theta42/agent.yml`.

## [v0.1.0] - 2026-08-01

### Added
- Initial release of `theta-agent` Go daemon replacing legacy bash metric scripts.
- Persistent outbound WebSocket telemetry and local capability matrix enforcement.
