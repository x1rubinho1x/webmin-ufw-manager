# UFW Firewall for Webmin

A third-party Webmin module for managing Ubuntu’s Uncomplicated Firewall (UFW). Inspect saved rules alongside service names and listening processes, edit rule comments, and review the exact UFW commands before applying a change.

## Installation

The module targets Ubuntu 26.04 with Webmin, Python 3 and UFW. Listener information uses `ss` from `iproute2`.

1. Obtain `ufw-manager-1.4.0.wbm.gz` from a release or build it from this checkout using the command below.
2. In **Webmin → Webmin Configuration → Webmin Modules**, select **From uploaded file**, choose the `.wbm.gz` and install it. Use the same procedure to upgrade.
3. Refresh Webmin and open **Networking → UFW Firewall**. Compare the displayed rules with `sudo ufw show added`.

Installing the module leaves your firewall configuration alone. Before enabling UFW remotely, review the rules for your actual Webmin and SSH ports and the source address the server sees. The [user guide](ufw-manager/README.md) covers first-time setup, read-only access and removal.

## Working with rules

- Filter by address, port, protocol, service, process or comment. Compare overlapping rules before removing one.
- Read comments in the rightmost column. Drag a column divider to resize it, or focus it and use the arrow keys.
- Select several rules and review the removal list. The module checks that the rules still match the preview before applying it and verifies each removal before continuing.

## Build from source

From the repository root, run:

```sh
python3 scripts/build.py
```

The installer is written to `dist/`. The build uses the version in `ufw-manager/module.info` and sets the CGI executable permissions even when built on Windows. On Windows, use `python` in place of `python3`.

## Tests

Run these from the repository root with Python 3.11 or newer and Node.js 22 or newer. The tests simulate firewall changes and can run without administrator access.

```sh
python3 -B -m unittest discover -s tests
node tests/test_columns.cjs ufw-manager/columns.js
node tests/test_selection.cjs ufw-manager/selection.js
```

GitHub Actions runs the tests, checks the Perl renderer’s syntax and builds the installer on pushes and pull requests. For release testing, install the generated package on a test Webmin instance and check the dashboard, the review form, and the read-only view in the active theme.

## Licence

[BSD 3-Clause](LICENSE). A copy is included in the Webmin installer.
