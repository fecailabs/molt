# Verifying parity

A rewrite is done when every ledger row is implemented and checked.

## Evidence per row

| Row kind | Check |
|----------|-------|
| Menu command, IPC handler | Trigger it in the new program; compare the result with the original's (same input, same output file or state) |
| Dialog | Screenshot of the new dialog next to the reference; every control present and wired |
| Setting (registry key) | Change it, restart, confirm it persisted in the config file |
| File type | Open a file written by the original; save and reopen it in the original under compatibility mode |
| Network endpoint | Same requests (method, path, headers that matter, body shape); use a capture or a mock server |
| Native module function | Unit test with inputs and expected outputs taken from the decompiled behaviour |
| Platform behaviour | Tested on X11 and Wayland where it differs |

Write the check into the ledger's “Verified by” column.

## Screenshots

```sh
molt verify out/<id> --timeout 60 --screenshot linux.png
molt verify ref/<id> --timeout 120 --screenshot reference.png   # compatibility-mode original
```

`verify` runs GUI programs on a private Xvfb, so screenshots are
reproducible and nothing opens on the user's screen; `--visible` uses the
real display. A screen that stays one colour is reported as a warning.
Always look at the image: dialogs reporting errors pass text checks.

## Decompiled code

For native rewrites, `rea:verify_reconstruction` and
`rea:evaluate_reconstruction_coverage` measure which obligations from the
reconstruction ledger the new code covers. Report coverage with the
remaining unknowns.

## Reporting

Give the counts (rows done / total), list unchecked rows by name, attach
the screenshots, and say which checks were manual.
