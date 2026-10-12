# Portable data and settings recovery

`AppPaths.Root` uses the executable directory (or its parent for an AppData host), not the working
directory. `UserData` owns settings, editable languages, one recovery copy and persistent Tor state.
`AppCache` owns logs, generated session files, shortcuts and the embedded-tools stamp. `UserCache`
owns downloaded bridges and Tor's replaceable descriptor caches, including active `.new` journals.
See the [configuration table](../README.md#configuration) for the paths.

Helpers remain inside the signed host. `Binaries.EnsureExtracted` opens the archive only beneath
`AppData/Tools`, checks each entry against that directory boundary, replaces files atomically and
stamps the archive digest only after all required files are present. No ProgramData extraction is
performed. Absolute PATH entries take precedence. The transport's whitespace restriction is
handled by `TorRcBuilder` using an available short path.

`PortableDataMigration.Run` imports the former per-user layout only when portable settings are
absent and a legacy `settings.json` exists. It copies current languages, one recovery document,
Tor state, the bridge cache and child process records without overwriting existing destination
files. Settings are committed last. The legacy settings file is retained as `.migrated`; a
failed final copy restores its original name. Retiring the legacy primary prevents a removed
portable profile from being silently recreated from old settings on a later fresh start.

`AppSettings` owns immutable profile values, unique names and a protected compiled-in Default.
There is no second live preference copy, property-name copying or public profile ID. The file stores
only editable profiles and `SelectedProfileName`. Old IDs are read only to migrate selection to its
actual name. The setting definitions own typed updates, resets and effects; controls do not decide
which edits restart the connection. Saving succeeds before a replacement value is published.

`AppSettings.Save` writes a temporary file, atomically replaces the primary and retains one previous
document under `UserData/Recovery/settings.previous.json`. Sharing violations receive bounded
retries. Save failure reaches the action's error boundary; it is not reported as success.
`Load` retains an unreadable primary under Recovery
and tries the previous document. A readable backup restores all profiles and the selected profile.
If existing settings cannot be recovered, initialization stops instead of silently replacing them
with defaults. Only an installation without saved settings starts with fresh defaults.

`Verification` references the real application and checks profile isolation, protected defaults,
bridge preservation, failed-save atomicity, legacy selection, recovery, typed effects, PATH
precedence, linked locations and real shell shortcuts. It also exercises the control protocol on
loopback, including a 650 event between 250 reply lines. Test fixtures and host logs belong in
NewTemp output, not an extra build/test tree inside the source project.
