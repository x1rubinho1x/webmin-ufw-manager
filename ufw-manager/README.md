# UFW Firewall for Webmin

Version 1.4.0. A third-party module for Ubuntu 26.04 with Webmin, Python 3 and UFW. Webmin handles sign-in and module permissions. Firewall changes go through /usr/sbin/ufw.

To upgrade from an earlier version, install the new archive over the existing module, refresh Webmin and reopen **Networking → UFW Firewall**.

The module uses Webmin form controls and the active theme. The English interface catalogue is in `lang/en`. Webmin selects the available language for the signed-in user. Rule comments, service names and command output retain their original text.

## Inspecting rules

To delete several rules, filter the list first if needed. Tick the rules beside their commands, or use **Select all visible rules**. Choose **Review selected removals**, check the listed commands and confirm the count. **Back to rules** leaves the selection unapplied. Changing the filter starts a new selection.

The module checks that the firewall snapshot still matches the review before starting. It removes each rule by its saved specification and checks UFW's saved rules after each command. If UFW reports an error or the result differs from the expected list, it stops and identifies confirmed removals, unconfirmed attempts and untouched selections. Review the current list before retrying. Completed removals remain in effect.

Drag the right edge of any saved-rules column heading to resize that column. You can also Tab to a divider and use the left or right arrow key. Hold Shift for larger steps. Wide tables scroll horizontally. The browser remembers your widths across searches and visits, with separate layouts for administrator and read-only views. Select **Reset column widths** above the table to restore automatic sizing.

- **Local listeners** shows TCP listening sockets and bound UDP sockets from the server's network namespace, including their address, process and PID when reported by ss. **All local TCP and UDP listeners** also shows bindings without a matching rule. A wildcard means all addresses of the reported family. An IPv6 socket can also accept IPv4 depending on its configuration. A binding alone does not establish external reachability. Refresh the page to take another snapshot.
- **Destination service** looks up the conventional name in /etc/services. A running process can use the same port for another purpose.
- **Overlap review** compares configured destination port lists and ranges, protocols, source and destination networks, direction and interface. It expands installed application profile ports such as OpenSSH. Open an overlap to see the other rule, shared ports, whether the match is broader or narrower and whether the actions differ. The removal preview repeats the comparison. The analysis concerns saved rule specifications, including when UFW is inactive. Rules with unmodelled conditions, including forwarded rules and source-port constraints, are explicitly marked. This is not a simulation of live rule order or an instruction to delete a rule.
- **Filter** combines free text, destination port, protocol and source. Search text includes the command, comment, service names and matched socket details. A destination port can match an entry inside a range or installed application profile. A source address or subnet matches overlapping explicitly specified source networks. Enter **any** for unrestricted sources. **Clear filters** restores the full list.
- Saved comments appear in the rightmost column. Administrators see the text directly above **Edit comment**. Read-only users see the same text under **Comment**.

## Installation

1. Open **Tools → Terminal** and run `sudo ufw status verbose`. If the command is missing, run `sudo apt install ufw`.
2. Open **Webmin → Webmin Configuration → Webmin Modules**. Choose **From uploaded file**, select the compressed module archive and click **Install Module**. Grant access to the intended administrator account.
3. Open **Networking → UFW Firewall**. Compare **Current status** with `sudo ufw status verbose` and **Saved user rules** with `sudo ufw show added`. Installing the module and opening the page make no firewall changes.

## First setup over a remote connection

For direct Webmin access, add an inbound **allow** rule for **tcp**, your Webmin listening port (normally **10000**) and your admin computer's address as seen by the server. Enter a network prefix if the entire network should have access. For a reverse proxy, VPN or SSH tunnel, identify and allow the actual connection path first. Add SSH access on its own listening port if you use it, and rules for other services you need to reach.

Select **Review rule**, check the command, then **Apply change**. With UFW inactive this saves the rule for activation. With UFW active it takes effect immediately. The form appends rules. Check the live order if an earlier rule already matches the same traffic. Once the saved rules cover your access, select **Review enabling UFW**, apply it and test a fresh login. Keep local or provider-console access available for the first activation. If you lose access, use that console to correct the allow rule or temporarily run `sudo ufw disable`.

## Controls

- Display live status and UFW's saved user rules, including rules created outside Webmin. The saved-rule report can differ from live evaluation order.
- Add single-port inbound allow, deny, reject and limit rules for TCP or UDP, with a source IP address, CIDR network or the explicit word **any**.
- Remove a recognised saved rule by its full specification. A generic rule can remove both the IPv4 and IPv6 entries. Use the UFW terminal interface for advanced rule creation, reordering and removal of entries without a removal button.
- Set incoming or outgoing default policy and enable or disable UFW. Use a single firewall manager for changes.
- Review the command before applying it. A review lasts five minutes and belongs to the signed-in user. A new review by that user replaces the previous one. Changes to the reported status or saved rules invalidate the review. Successful changes go to the Webmin Actions Log.
- Under **Webmin Users**, click this module for a user and set **May change UFW settings?** to **No** for read-only access. Users granted the module have management access by default.

## Removing the module

Use **Webmin Configuration → Webmin Modules → Delete**. Removing the interface leaves the UFW configuration in place. You can continue managing it with the Ubuntu ufw command.
