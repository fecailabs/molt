# Rebuilding the interface

## From `ui.json` (native programs)

Dialog templates give layout in **dialog units** (DLU). One horizontal DLU
is a quarter of the dialog font's average character width, one vertical DLU
an eighth of its height. For the common `MS Shell Dlg`/`Segoe UI` 8–9 pt
at 96 DPI that is about 1.5 px horizontally and 1.6 px vertically. Use the
positions to infer **structure** (rows, columns, groups, alignment), then
express it with layout containers; do not copy pixel positions.

| `kind` | Qt 6 | GTK 4 |
|--------|------|-------|
| `push-button`, `default-button` | `QPushButton` (default: `setDefault`) | `GtkButton` (default: `gtk_window_set_default_widget`) |
| `checkbox` | `QCheckBox` | `GtkCheckButton` |
| `radio` | `QRadioButton` in a `QButtonGroup` | `GtkCheckButton` with `set_group` |
| `group-box` | `QGroupBox` | `GtkFrame` with a label |
| `label` | `QLabel` (`&` → buddy mnemonic) | `GtkLabel` with mnemonic |
| `text-field` / `password-field` | `QLineEdit` (`Password` echo) | `GtkEntry` / `GtkPasswordEntry` |
| `text-area`, `rich-text` | `QPlainTextEdit` / `QTextEdit` | `GtkTextView` |
| `list` | `QListWidget` | `GtkListView` |
| `combo-box` | `QComboBox` | `GtkDropDown` |
| `table` (SysListView32) | `QTableView` | `GtkColumnView` |
| `tree` (SysTreeView32) | `QTreeView` | `GtkListView` with `GtkTreeListModel` |
| `tabs` | `QTabWidget` | `GtkNotebook` / `AdwViewStack` |
| `progress-bar`, `slider`, `spin-button` | `QProgressBar`, `QSlider`, `QSpinBox` | `GtkProgressBar`, `GtkScale`, `GtkSpinButton` |
| `date-picker` | `QDateEdit` | `GtkCalendar` in a popover |
| `image` | `QLabel` with a pixmap | `GtkPicture` |
| `link` | `QLabel` with rich text | `GtkLinkButton` |
| `custom` | look at the class name and the code that draws it | |

Menus: each `MenuItem` becomes an action named after its command id;
`&` marks the mnemonic, text after `\t` is the shortcut (map `Ctrl` to
`Ctrl`, keep standard shortcuts such as `Ctrl+O`). Disabled/checked
initial state comes from the resource; the code that changes it comes from
the decompiled `WM_INITMENUPOPUP`/update handlers.

String tables: move every string into the new program's translation
catalog (gettext `.po` or Qt `.ts`) with the original id in a comment, so
translations in the original's language resources can be carried over.

## From screenshots (any program)

Run the original in compatibility mode with `molt verify --screenshot` for
reference images. Electron programs have no dialog resources; their
interface is in the recovered HTML/CSS/JS and is ported as is.

## Making it native

Use impeccable for the redesign pass: `shape` to plan the screens from the
ledger, then build. Keep every function the original offers, follow the
platform's conventions (header bars on GNOME, menu bars on KDE/Qt apps,
portal file dialogs) and the user's light/dark theme. A faithful
reproduction of a Windows XP dialog is not the goal; reproducing what the
user can do with it is.
