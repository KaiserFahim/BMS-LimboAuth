# Graphical authentication dialogs

LimboAuth can show native Minecraft login, registration, and TOTP dialogs while a player is held in its virtual authentication world. Authentication still completes through LimboAuth's normal password, database, session, premium-account, Floodgate, brute-force, and post-authentication paths. A dialog submission is only input; it never authenticates a player by itself.

## Where the dialog appears

This implementation is **not a configuration-phase, pre-world dialog**. Velocity 3.4.0 contains configuration-state dialog packet classes, but its public `Player#showDialog` implementation is a no-op and LimboAuth does not receive the connection until LimboAPI starts the PLAY-state virtual world. Implementing a true pre-world flow would require coordinated lifecycle and packet-routing changes in Velocity and LimboAPI, outside a LimboAuth plugin's API boundary.

The implemented fallback is still before backend access: the Java client enters LimboAuth's isolated virtual world, immediately receives a native dialog, and cannot connect to a backend until all required password and TOTP checks succeed.

## Requirements and compatibility

- Java 21. The plugin bytecode remains Java 17-compatible, but the required Velocity 3.4.0 runtime line uses Java 21.
- Velocity 3.4.0. The build uses the Elytrium-published internal compile artifact `com.velocitypowered:velocity-proxy:3.4.0-20260126.005635-1` (`3.4.0-SNAPSHOT`) because Velocity does not publish its internal proxy classes as the stable Maven artifact.
- LimboAPI `1.1.27-SNAPSHOT` from the current `dev-build` release. The plugin compiles against the binary-compatible published `1.1.26` API and intentionally uses the stable 1.x package layout exposed by the runtime JAR.
- Java Edition clients 1.21.6 through 1.21.11 (protocols 771 through 774). Packet IDs are registered separately for the 1.21.6 and 1.21.9 protocol families. Future client protocols deliberately fall back to commands until their mappings are verified.

Capability is selected from the connecting player's negotiated protocol, never from the backend server version. Java clients older than 1.21.6 retain `/login`, `/register`, and `/2fa`. Floodgate players also retain the existing command flow; this feature does not implement Bedrock forms.

Minecraft's native text dialog input has no password/masked input type. Password characters are therefore visible while typed. LimboAuth does not place entered values in error messages, logs, titles, reopened dialogs, or configuration. Failed dialogs reopen with empty fields.

## Configuration

Existing configuration files remain valid. Reloading/generating the configuration adds `main.dialog` and the new `main.strings.dialog-*` entries.

```yaml
main:
  dialog:
    enabled: true
    display-mode: AUTO
    fallback-to-commands: true
    show-cancel-button: true
    allow-close-with-escape: false
    cancel-action: REOPEN
```

`display-mode` accepts:

- `AUTO`: use the native dialog for a verified supported Java protocol; otherwise use commands.
- `VIRTUAL_LIMBO`: explicitly select the same PLAY-state virtual-limbo implementation.
- `COMMANDS`: disable graphical authentication.

`cancel-action` accepts:

- `REOPEN`: reopen the current dialog with a cancellation message.
- `COMMANDS`: stop showing dialogs for that connection and show normal command instructions.
- `DISCONNECT`: disconnect without authenticating.

If `allow-close-with-escape` is `true`, Escape closes the client UI and the player may use the command flow. It never completes authentication and does not reset `main.auth-time`. When it is `false`, the native UI prevents Escape from closing it. `fallback-to-commands` controls whether a dialog construction/send failure displays command instructions; commands remain registered in either case.

All titles, descriptions, labels, buttons, cancellation text, and validation errors are under `main.strings` with the `dialog-` prefix and use the configured LimboAuth serializer. Dialog text is rendered to plain text because the native dialog packet schema used here carries these fields as component-compatible strings.

## Lifecycle and security behavior

- Registration and command registration call the same password-confirmation, length, unsafe-password, hashing, database, and post-registration code.
- Dialog and command login call the same hash migration, attempt counting, brute-force, TOTP, and post-authorization code.
- BCrypt/database work runs through Velocity's scheduler rather than Limbo's networking executor.
- Every displayed dialog has a connection-local generation in its custom action key. Duplicate, stale, and unexpected responses are ignored.
- A retry clears input values and keeps the original connection authentication deadline.
- Timeout, disconnect, cancellation, and successful completion invalidate pending actions. Asynchronous results re-check that the connection is still live before caching authentication or releasing the player to the existing backend flow.

## Installation

Install a current Velocity build and LimboAPI `1.1.27-SNAPSHOT` from the `dev-build` release, then replace the existing LimboAuth JAR. Keep the existing database and configuration; no migration is required. Start once to add the new defaults, review the visible-password limitation, and set `main.dialog.enabled: false` or `display-mode: COMMANDS` if native dialogs are not acceptable.

## Implementation references

The design was traced from AuthMe Reloaded 6.0.0 commit [`2ff4970ad405d083f858198a1cd0a3e9f6bda587`](https://github.com/AuthMe/AuthMeReloaded/tree/2ff4970ad405d083f858198a1cd0a3e9f6bda587), especially:

- [`PaperDialogFlowListener`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-paper-common/src/main/java/fr/xephi/authme/listener/PaperDialogFlowListener.java)
- [`PaperDialogHelper`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-paper-common/src/main/java/fr/xephi/authme/platform/PaperDialogHelper.java)
- [`PaperDialogActionKeys`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-paper-common/src/main/java/fr/xephi/authme/platform/PaperDialogActionKeys.java)
- [`PreJoinDialogService`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-core/src/main/java/fr/xephi/authme/service/PreJoinDialogService.java)
- [`DialogWindowService`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-core/src/main/java/fr/xephi/authme/service/DialogWindowService.java)
- [`AsynchronousJoin`](https://github.com/AuthMe/AuthMeReloaded/blob/2ff4970ad405d083f858198a1cd0a3e9f6bda587/authme-core/src/main/java/fr/xephi/authme/process/join/AsynchronousJoin.java)

AuthMe Reloaded is GPL-3.0 and LimboAuth is AGPL-3.0. This implementation adapts the flow and lifecycle concepts to Velocity/LimboAPI and implements its own packet/state code; AuthMe is not a runtime dependency and no Paper/Bukkit API is used.

## Validation boundary

Automated tests cover registration validation, password hash success/failure, TOTP success/failure, attempt exhaustion, cancellation, duplicate/stale submissions, close-on-timeout/disconnect semantics, and supported/unsupported protocol bounds. The full Gradle build also runs Checkstyle and SpotBugs.

A live Velocity/LimboAPI server and Minecraft clients were not available in the build environment. Manual testing is still required for client rendering and packet exchange on each supported protocol, cancellation/Escape UX, Floodgate command fallback, timeout/disconnect races on a real connection, and the final backend handoff.
