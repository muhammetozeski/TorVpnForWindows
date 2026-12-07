# Portable data and atomic settings

`AppPaths.Root` uses the executable directory (or its parent for an AppData host), not the working
directory. `UserData` owns the only settings document, editable languages and persistent Tor state.
`AppCache` owns logs, generated session files, shortcuts and the embedded-tools stamp. `UserCache`
owns downloaded bridges and Tor's replaceable descriptor caches, including active `.new` journals.
See the [configuration table](../README.md#configuration) for the paths.

Helpers remain inside the signed host. `Binaries.EnsureExtracted` opens the archive only beneath
`AppData/Tools`, checks each entry against that directory boundary, replaces files atomically and
stamps the archive digest only after all required files are present. No ProgramData extraction is
performed. Absolute `PATH` entries take precedence unless accompanied by a package-manager `.shim`
sidecar (which injects conflicting flags and spawns wrapper processes) or marked faulty after a
runtime crash, in which case resolution falls back to the bundled binary. The transport's whitespace
restriction is handled by `TorRcBuilder` using an available short path.

`PortableDataMigration.Run` imports the former per-user layout only when portable settings are
absent and a legacy `settings.json` exists. It copies current languages,
Tor state, the bridge cache and child process records without overwriting existing destination
files. Settings are moved last without producing a `.migrated` backup. Retiring the legacy primary prevents a removed
portable profile from being silently recreated from old settings on a later fresh start.

`AppSettings` owns immutable profile values, unique names and a protected compiled-in Default.
There is no second live preference copy, property-name copying or public profile ID. The file stores
only editable profiles and `SelectedProfileName`, omitting any `SettingsValues` property or
`AdvancedSettings` entry that matches its compiled code default (`O(1)` per property via
`DefaultJsonTypeInfoResolver` and sparse `ImmutableDictionary` removal) so future default updates are
never shadowed by stale JSON values. Old IDs are read only to migrate selection to its actual name.
The setting definitions own typed updates, resets and effects; controls do not decide which edits
restart the connection. Mutable static resilience, timeout, threshold and network fields remain in
their owning classes under `[ShowInUI]`: `ShowInUIRegistry` discovers them lazily on first UI
expansion or non-empty override load, records each field's compiled `CodeDefault`, and synchronizes
live static values across profile loads, switches and resets without cross-profile leakage. Saving
succeeds before a replacement value is published.

`AppSettings.Save` writes a temporary file and atomically replaces the only settings document;
no previous/broken/recovery copy is generated. The temporary file is removed after success or
failure. Sharing violations receive bounded retries. Save failure reaches the action's boundary
and leaves the selected in-memory value unchanged. Unreadable settings are reported and preserved
in place rather than overwritten with defaults. Only an installation without saved settings starts
with fresh defaults. Removed leftovers are held outside the project/install tree in C:\E\ZSilbeni.

`Verification` references the real application and checks profile isolation, protected defaults,
sparse default-omitting `settings.json` persistence, `[ShowInUI]` reflection/localization/live-static
isolation, bridge preservation, failed-save atomicity, legacy selection, no-copy saves and corrupt-file preservation, typed effects, PATH
precedence, linked locations (preserving directory links and `current` junctions in saved program lists while resolving their targets per session) and real shell shortcuts. It also exercises the control protocol on
loopback, including a 650 event between 250 reply lines. Test fixtures and host logs belong in
NewTemp output, not an extra build/test tree inside the source project.
