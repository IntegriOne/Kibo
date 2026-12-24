# Extensions workspace

For the current design and runtime plan, see [Rancangan runtime dan alur Load](rancangan-runtime.md).

## Dynamic UI experiment (Extension Views)

Try the standalone renderer using the two example folders from [Extension Views](../../examples/extension_renderer/main.rs). The contract, limits, and interaction rules are documented in [views.md](views.md).

Run from the repository root (`target/` only holds ignored build output):

~~~powershell
cargo run --frozen --example extension_renderer -- examples/extensions/reading-room examples/extensions/workshop
~~~

Choose **Load folder** to open one additional extension. **Auto preview** is enabled initially. Each second it re-reads the active extension's folder in the background and renders a saved, valid manifest change as a whole. A failed edit leaves the last valid tab visible. Current field values survive when their view and typed control IDs remain compatible. To capture the tested light/dark and narrow layouts, set `$env:KIBO_VIEW_SCREENSHOTS = '1'` before running:

~~~powershell
cargo test --frozen --example extension_renderer
~~~

The sample extension folders are plain JSON. Change a button label, arrange new panels or swap a subtree. Save the manifest and watch the loaded tab update. This small experiment runs the renderer in a separate example process. Kibo's main desktop still has its session-only Installed UI and has not connected this renderer or its watcher to the worker runtime.

## Kibo Extensions UI today

Open **Extensions → Installed** between **Organizer** and **MCP**. On small windows use **View → Extensions** or search for Extensions in the command palette.

![Kibo Extensions showing the empty Installed table and the Details pane](installed.png)

## Add a folder

1. Click **Add** and then **Select folder…**.
2. Pick one local directory. Check the path and click **Add folder**.
3. Select the row to see its name, location, and status under **Details**. Adding the same path again offers **Show in list**.

![Load extension dialog with a folder selected in dark mode](folder.png)

The picker adds a path to an in-memory list. **Kibo does not read the folder contents or run extension code.** A folder can be empty. No manifest, build, or package is required for this UI preview.

- **Search** matches the folder name or type. **Up** and **Down** swap visible rows, keeping filtered rows in place.
- **Remove** forgets the row and leaves the directory and its files intact.
- **Extensions settings** opens **Settings → Tools → Extensions**. Use **Select folder…** there to change the starting directory for the next picker. **Reset** restores the system default.
- The list and starting directory follow the application across project switches. They are never written into a project and disappear when Kibo closes.

## What is available

| Page | Current behavior |
|---|---|
| Installed | Folder list, selection, search, ordering, Details, Output and Errors. The runtime switches are disabled. |
| Store | Empty catalog and a shortcut to add a local folder. No marketplace access. |
| APIs | Searchable notes on the current UI. Select a topic, copy its text, or use the search bar below the text. The starter project and SDK are unavailable. |
| Custom scan checks | Empty list and help. Creation, import and execution are disabled. |
| Script library | Empty list and help. Creation, import and execution are disabled. |
| Extensions settings | Starting folder for this session. Startup and reload options are disabled. |

## UI reference and code

The layout follows the Java Open Suite desktop at revision `aefc63b` in the sibling `../open-suite` checkout. Its `src/opensuite/extensions/ExtensionsTool.java` declares the page order. `InstalledPanel.java` and `LoadExtensionDialog.java` define the list, detail tabs and file picker. Kibo uses its native Iced controls and selects a directory in place of Open Suite's Java, Python or Ruby file.

| Kibo source | Responsibility |
|---|---|
| [main.rs](../../src/iced_ui/main.rs) and [shell.rs](../../src/iced_ui/shell.rs) | Top-level tab, page navigation and modal overlays |
| [extensions.rs](../../src/iced_ui/extensions.rs) | Session state, native picker, list operations and handling stale picker results |
| [installed.rs](../../src/iced_ui/extensions/installed.rs) | Installed table, system impact strip and detail panels |
| [pages.rs](../../src/iced_ui/extensions/pages.rs) and [reference.rs](../../src/iced_ui/extensions/reference.rs) | Dialogs, settings, empty library views and searchable reference |
| [tests.rs](../../src/iced_ui/extensions/tests.rs) | Mouse events through the real widget tree and simulated folder picker results |

From the repository root, run `cargo test --locked --bin kibo -- extensions::`. Set `KIBO_EXT_UI_SCREENSHOTS=1` to capture the widget renders under `target/`. The screenshots above use the test renderer on Windows.
