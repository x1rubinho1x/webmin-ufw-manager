import importlib.util
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("manager", Path(__file__).resolve().parents[1] / "ufw-manager" / "manager.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
import rule_view as rv


class ModuleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = tmp.name
        self.status = "Status: inactive"
        self.added = "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp"
        self.changes = []

    def run_ufw(self, *args):
        if args == ("status", "verbose"):
            return self.status
        if args == ("show", "added"):
            return self.added
        self.changes.append(args)
        return "Command completed"

    def request(self, fields, method="POST", user="admin", manage=True, page=None):
        route = page or ("dashboard" if method == "GET" else "change")
        return m.handle(dict(page=route, method=method, user=user, manage=manage, directory=self.directory, fields=fields),
                        self.run_ufw)

    def review(self, change="enable", **fields):
        page = self.request(dict(change=change, step="review", **fields))
        self.assertRegex(page["token"], r"^[0-9a-f]{64}$")
        return page["token"]

    def apply(self, token, **kwargs):
        return self.request(dict(step="apply", token=token), **kwargs)

    def test_inactive_view(self):
        page = self.request({}, method="GET")
        self.assertTrue(page["inactive"])
        self.assertEqual(page["rows"][0]["rule"], "ufw allow 22/tcp")
        self.assertTrue(page["rows"][0]["selectable"])
        self.assertFalse(self.changes)
        self.assertFalse(list(Path(self.directory).iterdir()))

    def test_active_view(self):
        self.status = "Status: active\nDefault: deny (incoming), allow (outgoing)"
        self.assertFalse(self.request({}, method="GET")["inactive"])
        self.apply(self.review("disable"))
        self.assertEqual(self.changes, [("--force", "disable")])

    def test_sidebar_navigation_post(self):
        for fields in ({}, {"xnavigation": "1"}):
            for manage in (True, False):
                p = self.request(fields, page="dashboard", manage=manage)
                self.assertEqual(p["view"], "dashboard")
                self.assertEqual(p["rows"][0]["selectable"], manage)
        self.assertFalse(list(Path(self.directory).iterdir()))
        self.assertFalse(self.changes)

    def test_back_from_review(self):
        self.assertEqual(self.request({}, page="dashboard")["view"], "dashboard")
        page = self.request(dict(change="enable", step="review", xnavigation="1"))
        self.assertEqual(page["view"], "review")
        self.assertEqual(page["command"], "ufw --force enable")
        self.assertEqual(self.request({}, method="POST", page="dashboard")["view"], "dashboard")
        self.assertFalse(self.changes)

    def test_dashboard_post_cannot_apply(self):
        token = self.review()
        page = self.request(dict(step="apply", token=token), page="dashboard")
        self.assertEqual(page["view"], "dashboard")
        self.assertFalse(self.changes)
        self.apply(token)
        self.assertEqual(self.changes, [("--force", "enable")])

    def test_change_route_requires_post(self):
        with self.assertRaises(m.FormError):
            self.request(dict(step="apply", token=self.review()), method="GET", page="change")
        self.assertFalse(self.changes)

    def test_read_only(self):
        self.assertIsNone(self.request({}, method="GET", manage=False)["rows"][0]["key"])
        with self.assertRaises(m.FormError):
            self.apply(self.review(), manage=False)
        self.assertFalse(self.changes)

    def test_client_cannot_change_reviewed_command(self):
        token = self.review("add", policy="allow", protocol="tcp", source="192.168.1.50", port="10000")
        self.assertFalse(self.changes)
        result = self.request(dict(step="apply", token=token, change="disable"))
        self.assertEqual(self.changes, [tuple("allow in proto tcp from 192.168.1.50 to any port 10000".split())])
        self.assertIn("10000", result["audit"])

    def test_scope_and_expiry(self):
        token = self.review()
        with self.assertRaises(m.FormError):
            self.apply(token, user="someone else")
        with patch.object(m.time, "time", return_value=m.time.time() + 305), self.assertRaises(m.FormError):
            self.apply(token)
        self.assertFalse(self.changes)

    def test_replay_and_refresh(self):
        old, current = self.review(), self.review()
        with self.assertRaises(m.FormError):
            self.apply(old)
        self.apply(current)
        with self.assertRaises(m.FormError):
            self.apply(current)
        self.assertEqual(self.changes, [("--force", "enable")])

    def test_same_review_parallel(self):
        token = self.review()
        def attempt(_):
            try:
                self.apply(token)
                return True
            except m.FormError:
                return False
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(attempt, range(2))), [False, True])
        self.assertEqual(self.changes, [("--force", "enable")])

    def test_stale_saved_rule(self):
        token = self.review("delete", rule=m.fingerprint("ufw allow 22/tcp"))
        self.added += "\nufw allow 443/tcp"
        with self.assertRaisesRegex(m.FormError, "changed"):
            self.apply(token)
        self.assertFalse(self.changes)

    def test_removal(self):
        for line, expected in [
                ("ufw allow 22/tcp", ["delete", "allow", "22/tcp"]),
                ("ufw allow 'Nginx Full' comment 'Web requests'", ["delete", "allow", "Nginx Full", "comment", "Web requests"]),
                ("ufw route allow 443/tcp", ["route", "delete", "allow", "443/tcp"])]:
            self.added = line
            self.apply(self.review("delete", rule=m.fingerprint(line)))
            self.assertEqual(self.changes[-1], tuple(expected))

    def test_policy(self):
        self.apply(self.review("default", policy="allow", direction="outgoing"))
        self.assertEqual(self.changes, [("default", "allow", "outgoing")])

    def batch_fixture(self, fail_at=0, unexpected=False):
        lines = ["ufw allow 22/tcp", "ufw route allow 443/tcp", "ufw allow 53/udp comment 'Operatorâ€™s DNS'"]
        self.added = "\n".join(lines)
        def simulate(*args):
            if args == ("show", "added"):
                return self.added
            if args == ("status", "verbose"):
                return self.status
            self.changes.append(args)
            if len(self.changes) == fail_at:
                raise m.FormError("UFW error <test>")
            entries = list(m.saved_rules(self.added))
            matched = [line for line, a in entries if tuple(m.delete_args(a)) == args]
            self.assertEqual(len(matched), 1)
            self.added = "\n".join(line for line, _ in entries if line not in matched)
            if unexpected:
                self.added += "\nufw allow 8000/tcp"
            return "Rule deleted"
        self.run_ufw = simulate
        return lines

    def selected(self, lines):
        return {"sel_" + m.fingerprint(line): "1" for line in lines}

    def test_batch_filtered_native_controls(self):
        lines = self.batch_fixture()
        page = self.request({"f_proto": "udp"}, method="GET")
        self.assertEqual([r["key"] for r in page["rows"] if r["selectable"]], [m.fingerprint(lines[2])])
        self.assertTrue(all(not r["selectable"] and r["key"] is None
                            for r in self.request({}, method="GET", manage=False)["rows"]))

    def test_bulk_removal_uses_only_reviewed_rules(self):
        lines = self.batch_fixture()
        selected = [lines[2], lines[1]]
        page = self.request(dict(step="review", change="delete_selected", **self.selected(selected)))
        self.assertEqual(page["view"], "batch_review")
        self.assertEqual(len(page["commands"]), 2)
        self.assertIn("ufw route delete allow 443/tcp", page["commands"])
        self.assertFalse(any("22/tcp" in cmd for cmd in page["commands"]))
        self.assertFalse(self.changes)
        token = page["token"]
        result = self.request(dict(step="apply", token=token, **self.selected(lines)))
        self.assertEqual(self.added, lines[0])
        self.assertEqual([status for status, _ in result["results"]].count("Removal confirmed"), 2)
        self.assertEqual(self.changes[0], ("route", "delete", "allow", "443/tcp"))
        self.assertIn("53/udp", result["audit"])
        with self.assertRaises(m.FormError):
            self.apply(token)
        self.assertEqual(len(self.changes), 2)

    def test_batch_stale_empty_ambiguous_and_malformed(self):
        lines = self.batch_fixture()
        for fields in ({}, self.selected([*lines, "ufw allow 4/tcp"]),
                       {**self.selected(lines), "sel_bad": "1"}):
            with self.assertRaises(m.FormError):
                self.review("delete_selected", **fields)
        token = self.review("delete_selected", **self.selected(lines))
        self.added += "\n" + lines[0]
        with self.assertRaisesRegex(m.FormError, "changed"):
            self.apply(token)
        with self.assertRaises(m.FormError):
            self.review("delete_selected", **self.selected(lines))
        self.assertFalse(self.changes)

    def test_batch_stops_at_failure_and_requires_fresh_review(self):
        lines = self.batch_fixture(fail_at=2)
        token = self.review("delete_selected", **self.selected(lines))
        with self.assertRaises(m.FormError):
            self.apply(token, manage=False)
        with self.assertRaises(m.FormError):
            self.apply(token, user="other")
        result = self.apply(token)
        self.assertEqual(self.added.splitlines(), lines[1:])
        self.assertEqual([r[0] for r in result["results"]], ["Removal confirmed", "Removal unconfirmed", "Not attempted"])
        self.assertEqual(result["stopped"], "UFW error <test>")
        self.assertEqual(len(self.changes), 2)
        with self.assertRaises(m.FormError):
            self.apply(token)
        fresh = self.review("delete_selected", **self.selected(lines[1:]))
        self.apply(fresh)
        self.assertEqual(self.added, "")

    def test_batch_unexpected_change_midway(self):
        lines = self.batch_fixture(unexpected=True)
        token = self.review("delete_selected", **self.selected(lines))
        result = self.apply(token)
        self.assertIn("Other saved rules also changed", result["stopped"])
        self.assertEqual([status for status, _ in result["results"]].count("Not attempted"), 2)
        self.assertEqual(len(self.changes), 1)

    def test_batch_ufw_success_without_removal(self):
        lines = self.batch_fixture()
        token = self.review("delete_selected", **self.selected(lines))
        del self.run_ufw  # Default stub reports success but leaves the rule list intact.
        result = self.apply(token)
        self.assertIn("still appears", result["stopped"])
        self.assertEqual([status for status, _ in result["results"]].count("Not attempted"), 2)
        self.assertEqual(len(self.changes), 1)

    def test_invalid_input(self):
        base = dict(policy="allow", protocol="tcp", port="443", source="any")
        for fields in (dict(port="0"), dict(port="65536"), dict(protocol="other"), dict(policy="reset"),
                       dict(source=""), dict(source="192.168.5.9/24"), dict(source="--force")):
            with self.subTest(fields=fields), self.assertRaises(m.FormError):
                m.rule_args(base | fields)
        for source in ("any", "2001:db8::4", "2001:db8::/64", "192.168.1.0/24"):
            self.assertIn(source, m.rule_args(base | dict(source=source)))

    def test_error_consumes_review(self):
        token = self.review()
        self.status = "unexpected output"
        with self.assertRaises(m.FormError):
            self.apply(token)
        self.status = "Status: inactive"
        with self.assertRaisesRegex(m.FormError, "expired"):
            self.apply(token)

    def test_get_ignores_action(self):
        self.request(dict(step="apply", token=self.review()), method="GET")
        self.assertFalse(self.changes)

    def test_escaping(self):
        self.added = "ufw allow 443/tcp comment '<example>'"
        page = self.request({}, method="GET")
        self.assertEqual(page["rows"][0]["comment"], "<example>")
        self.assertNotIn("html", page)

    def test_saved_comment_visible_in_rightmost_cell(self):
        self.added = "ufw allow 22/tcp comment 'Operator's <LAN> & VPN'\nufw allow 53/udp"
        for manage in (False, True):
            first, second = self.request({}, method="GET", manage=manage)["rows"]
            self.assertEqual(first["rule"], "ufw allow 22/tcp")
            self.assertEqual(first["comment"], "Operator's <LAN> & VPN")
            self.assertEqual(second["comment"], "")
            self.assertEqual(first["key"] is not None, manage)
        self.assertFalse(self.changes)

    def test_comment_visibility_after_filtering_or_clearing(self):
        self.added = 'ufw allow 22/tcp comment "Admin access"\nufw allow 53/udp'
        page = self.request({"q": "Admin access"}, method="GET", manage=False)
        self.assertEqual([r["comment"] for r in page["rows"]], ["Admin access"])
        self.assertEqual(page["total"], 2)
        self.added = "ufw allow 22/tcp comment ''"
        self.assertEqual(self.request({}, method="GET")["rows"][0]["comment"], "")

    def test_local_service_file(self):
        path = Path(self.directory) / "services"
        self.assertEqual(m.read_services(path), {})
        path.write_text("# Local service names\nssh\t22/tcp\n"
                        "domain 53/udp dns # alias\nduplicate 53/udp\n"
                        "my-dashboard 8112/tcp\ninvalid 99999/tcp\nunknown\n", encoding="utf8")
        self.assertEqual(m.read_services(path), {(22, "tcp"): "ssh", (53, "udp"): "domain",
                                                 (8112, "tcp"): "my-dashboard"})

    def test_service_name_matching(self):
        names = {(53, "tcp"): "domain", (53, "udp"): "other-name", (22, "tcp"): "ssh"}
        for rule, expected in [
            ("allow 53/udp", ["53/udp (other-name)"]),
            ("allow 22", ["22/tcp (ssh)"]),
            ("allow 53", ["53/tcp (domain)", "53/udp (other-name)"]),
            ("allow 22:30,53/tcp", ["22/tcp (ssh)", "53/tcp (domain)"]),
            ("route allow proto tcp from any port 53 to 10.0.0.1 port 22", ["22/tcp (ssh)"]),
            ("deny from any port 22 to any", []), ("allow in on 22", []),
            ("allow to any port 53 proto udp comment 22", ["53/udp (other-name)"]),
            ("allow OpenSSH", []), ("allow 54321/tcp", [])]:
            with self.subTest(rule=rule):
                self.assertEqual(m.destination_services(rule.split(), names), expected)

    def test_labels_on_view_and_review(self):
        with patch.object(m, "read_services", return_value={(22, "tcp"): "ssh<local>"}):
            page = self.request({}, method="GET", manage=False)
            self.assertEqual(page["rows"][0]["services"], ["22/tcp (ssh<local>)"])
            page = self.request(dict(step="review", change="delete", rule=m.fingerprint("ufw allow 22/tcp")))
            self.assertEqual(page["command"], "ufw delete allow 22/tcp")
            self.assertEqual(page["services"], ["22/tcp (ssh<local>)"])
        self.assertFalse(self.changes)

    def test_named_entries_in_wide_range(self):
        names = {(p, "tcp"): f"local-{p}" for p in range(6000, 6006)}
        entries = m.destination_services(["allow", "1:65535/tcp"], names)
        self.assertEqual(len(entries), 6)
        self.assertIn("6005/tcp (local-6005)", entries)

    def test_application_profiles_and_port_intersections(self):
        path = Path(self.directory) / "openssh-server"
        path.write_text("[OpenSSH]\nports=22/tcp\n[Mixed Ports]\nports=100:110/tcp|53/udp\n", encoding="utf8")
        profiles = rv.read_profiles(path.parent)
        full = rv.scope_for(["allow", "22"], profiles)
        ssh = rv.scope_for(["allow", "OpenSSH"], profiles)
        self.assertIn("broader", rv.overlap(full, ssh))
        self.assertIn("Only this rule includes 22/udp", rv.overlap(full, ssh))
        self.assertIn("narrower", rv.overlap(ssh, full))
        self.assertIn("Same match", rv.overlap(ssh, rv.scope_for(["deny", "22/tcp"], profiles)))
        mixed = rv.scope_for(["allow", "Mixed Ports"], profiles)
        self.assertIn("Partial overlap (105:110/tcp)", rv.overlap(mixed, rv.scope_for(["allow", "105:115/tcp"], {})))

    def test_overlap_networks_direction_and_interfaces(self):
        def rule(text):
            return rv.scope_for(text.split(), {})
        lan = rule("allow in on eth0 from 192.168.1.0/24 to any port 22 proto tcp")
        self.assertIn("narrower", rv.overlap(lan, rule("allow 22/tcp")))
        for text in ("allow out 22/tcp", "allow in on eth1 22/tcp", "allow 22/udp",
                     "allow from 192.168.2.0/24 to any port 22", "allow to 2001:db8::1 port 22"):
            self.assertIsNone(rv.overlap(lan, rule(text)))
        for text in ("route allow 22/tcp", "allow from any port 22 to any port 22", "allow UnknownProfile"):
            self.assertIsNone(rule(text))

    def test_socket_bindings_processes_and_addresses(self):
        data = ('tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=12,fd=3))\n'
                'udp UNCONN 0 0 192.168.1.2%eth0:53 0.0.0.0:*\n'
                'tcp LISTEN 0 32 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=12,fd=4),("systemd",pid=1,fd=1))')
        sockets = rv.parse_sockets(data, 4)
        self.assertIn("loopback", sockets[0].label())
        self.assertIn("PID 12", sockets[0].label())
        self.assertIn("specific address", sockets[1].label())
        self.assertIn("process unavailable", sockets[1].label())
        self.assertIn("all IPv4 addresses", sockets[2].label())
        self.assertIn("systemd (PID 1)", sockets[2].label())
        v6 = rv.parse_sockets("tcp LISTEN 0 128 [::]:22 [::]:*", 6)[0]
        self.assertIn("all IPv6 addresses", v6.label())
        rule = rv.scope_for("allow to 192.168.1.2 port 22 proto tcp".split(), {})
        self.assertEqual([rv.listener_matches(rule, s) for s in [*sockets, v6]], [False, False, True, False])

    def test_ss_partial_failure_keeps_available_family(self):
        with patch.object(rv.subprocess, "run", side_effect=[
                rv.subprocess.CompletedProcess([], 0, "tcp LISTEN 0 128 *:22 *:*"),
                OSError("unavailable")]) as proc:
            sockets, message = rv.read_listeners()
        self.assertEqual(len(sockets), 1)
        self.assertIn("IPv6", message)
        self.assertEqual(proc.call_count, 2)

    def test_filter_range_subnet_service_and_owner(self):
        self.added = ("ufw allow from 192.168.1.0/24 to any port 21114:21119 proto tcp comment 'Remote desktop'\n"
                      "ufw allow 22/tcp")
        socket = rv.Listener("tcp", 21117, "0.0.0.0", 4, "relay (PID 42)")
        with patch.object(m, "read_listeners", return_value=([socket], "")), patch.object(
                m, "read_services", return_value={(21117, "tcp"): "localservice"}):
            for q in ("localservice", "relay", "desktop"):
                fields = dict(q=q, f_port="21117", f_src="192.168.1.21", f_proto="tcp")
                self.assertEqual(len(self.request(fields, method="GET", manage=False)["rows"]), 1)
                self.assertEqual(len(self.request(dict(fields, f_proto="udp"), method="GET")["rows"]), 0)
            self.assertEqual(len(self.request({}, method="GET")["rows"]), 2)
        self.assertFalse(self.changes)

    def test_overlaps_before_deletion_and_profile_filter(self):
        self.added = "ufw allow 22\nufw deny 22/tcp\nufw allow OpenSSH"
        with patch.object(m, "read_profiles", return_value={"OpenSSH": rv.port_ranges("22/tcp")}):
            page = self.request(dict(f_port="22", f_proto="tcp"), method="GET")
            self.assertEqual(len(page["rows"]), 3)
            result = self.request(dict(step="review", change="delete", rule=m.fingerprint("ufw allow OpenSSH")))
            self.assertEqual(len(result["overlap"]), 2)
            for txt in ("This rule is narrower", "Same match", "different actions"):
                self.assertTrue(any(txt in relation for relation, _ in result["overlap"]))
        self.assertFalse(self.changes)

    def test_comment_lifecycle(self):
        old = "Operator's SSH"
        self.added = f"ufw allow 22/tcp comment '{old}'"
        rule = m.fingerprint(self.added)
        self.assertEqual(list(m.saved_rules(self.added))[0][1][-1], old)
        for new in ("Adminâ€™s SSH <LAN>", "", "--note"):
            token = self.review("comment", rule=rule, comment=new)
            self.apply(token)
            self.assertEqual(self.changes[-1], ("allow", "22/tcp", "comment", new))
        token = self.review("add", policy="allow", port="22", protocol="tcp", source="any", comment="Remote access")
        self.apply(token)
        self.assertEqual(self.changes[-1][-2:], ("comment", "Remote access"))

    def test_webmin_translation_and_placeholders(self):
        with patch.dict(m.catalogue, {"ufw_err_empty": "Selectie ontbreekt",
                                      "ufw_process": "$2 / $1", "ufw_loopback": "bucle"}):
            with self.assertRaisesRegex(m.FormError, "Selectie ontbreekt"):
                m.selected_deletions({}, "")
            sock = rv.parse_sockets('tcp LISTEN 0 32 127.0.0.1:80 0.0.0.0:* users:(("$2",pid=12,fd=1))', 4)[0]
            self.assertIn("12 / $2", sock.label())
            self.assertIn("bucle", sock.label())

    def test_stale_comment_and_read_only(self):
        self.added = "ufw allow 22/tcp"
        token = self.review("comment", rule=m.fingerprint(self.added), comment="Admin access")
        with self.assertRaises(m.FormError):
            self.apply(token, manage=False)
        self.added += " comment 'Changed elsewhere'"
        with self.assertRaisesRegex(m.FormError, "changed"):
            self.apply(token)
        with self.assertRaises(m.FormError):
            self.review("comment", rule=m.fingerprint(self.added), comment="x\nsecond line")
        self.assertFalse(self.changes)


if __name__ == "__main__":
    unittest.main()
