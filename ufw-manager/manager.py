"""Webmin UFW module. The CGI supplies identity and module permissions."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

# Webmin runs the helper with python -I; only import siblings from the installed module.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from messages import catalogue, message
from rule_view import (split_comment, scope_for, overlap, read_listeners, read_profiles, port_ranges,
                       listener_matches)


class FormError(Exception):
    pass


def ufw(*args):
    try:
        result = subprocess.run(
            ["/usr/sbin/ufw", *args], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", timeout=60,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except FileNotFoundError:
        raise FormError(message("err_missing"))
    except subprocess.TimeoutExpired:
        raise FormError(message("err_timeout"))
    if result.returncode:
        raise FormError(result.stdout.strip() or message("err_exit", result.returncode))
    return result.stdout.strip()


def fingerprint(text):
    return hashlib.sha256(text.encode()).hexdigest()


def read_state(run):
    status = run("status", "verbose")
    first = status.splitlines()[:1]
    if first not in (["Status: active"], ["Status: inactive"]):
        raise FormError(message("err_status"))
    added = run("show", "added")
    return status, added


def rule_and_comment(line):
    # UFW encloses the final comment in literal quotes, even if it contains an apostrophe.
    base, marker, tail = line.partition(" comment '")
    if marker and tail.endswith("'"):
        return base, tail[:-1]
    return line, None


def saved_rules(added):
    """Replay a UFW-reported specification only when its action is recognised."""
    for line in added.splitlines():
        if not line.startswith("ufw "):
            continue
        try:
            base, comment = rule_and_comment(line)
            args = shlex.split(base)[1:]
            if comment is not None:
                args.extend(["comment", comment])
        except ValueError:
            args = []
        actions = {"allow", "deny", "reject", "limit"}
        supported = args and (args[0] in actions or
                              (args[0] == "route" and len(args) > 1 and args[1] in actions))
        if not supported or any(arg.startswith("-") for arg in split_comment(args)[0]):
            args = []
        yield line, args


def rule_args(fields):
    action = fields.get("policy")
    protocol = fields.get("protocol")
    port = fields.get("port", "")
    source = fields.get("source", "").strip()
    if action not in {"allow", "deny", "reject", "limit"} or protocol not in {"tcp", "udp"}:
        raise FormError(message("err_protocol"))
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise FormError(message("err_port"))
    if source != "any":
        try:
            if "%" in source:
                raise ValueError
            source = str(ipaddress.ip_network(source) if "/" in source else ipaddress.ip_address(source))
        except ValueError:
            raise FormError(message("err_source"))
    return [action, "in", "proto", protocol, "from", source, "to", "any", "port", str(int(port))]


def delete_args(args):
    if args[0] == "route":
        return ["route", "delete", *args[1:]]
    return ["delete", *args]


def selected_deletions(fields, added):
    keys = {name[4:] for name in fields if name.startswith("sel_")}
    if not keys:
        raise FormError(message("err_empty"))
    if any(not re.fullmatch("[0-9a-f]{64}", key) or fields["sel_" + key] != "1" for key in keys):
        raise FormError(message("err_selection"))
    rules = list(saved_rules(added))
    counts = Counter(line for line, _ in rules)
    selected = {line: delete_args(args) for line, args in rules
                if args and counts[line] == 1 and fingerprint(line) in keys}
    if len(selected) != len(keys):
        raise FormError(message("err_unique"))
    return selected


def command(fields, status, added):
    choice = fields.get("change")
    comment = fields.get("comment", "").strip()
    if len(comment.encode("utf-8")) > 255 or any(not ch.isprintable() for ch in comment):
        raise FormError(message("err_comment"))
    if choice == "add":
        return rule_args(fields) + (["comment", comment] if comment else [])
    if choice in {"delete", "comment"}:
        for line, args in saved_rules(added):
            if args and fingerprint(line) == fields.get("rule"):
                if choice == "comment":
                    base, old = split_comment(args)
                    if comment == old:
                        raise FormError(message("err_unchanged"))
                    return [*base, "comment", comment]
                return delete_args(args)
        raise FormError(message("err_disappeared"))
    if choice == "default":
        policy, direction = fields.get("policy"), fields.get("direction")
        if policy in {"allow", "deny", "reject"} and direction in {"incoming", "outgoing"}:
            return ["default", policy, direction]
    if choice in {"enable", "disable"}:
        if (choice == "enable") != (status.splitlines()[0] == "Status: inactive"):
            raise FormError(message("err_state"))
        return ["--force", choice]
    raise FormError(message("err_choice"))


def read_services(path=Path("/etc/services")):
    names = {}
    try:
        with path.open(encoding="utf-8", errors="replace") as entries:
            for line in entries:
                fields = line.partition("#")[0].split()
                if len(fields) < 2:
                    continue
                match = re.fullmatch(r"([0-9]{1,5})/(tcp|udp)", fields[1])
                if match and int(match[1]) <= 65535:
                    names.setdefault((int(match[1]), match[2]), fields[0])
    except OSError:
        pass
    return names


def destination_services(args, names):
    """Match numeric destination ports in a UFW rule against local service definitions."""
    if "comment" in args:
        args = args[:args.index("comment")]
    if not args or not names:
        return []
    if "to" in args or "from" in args:
        if "to" not in args:
            return []
        destination = args[args.index("to") + 1:]
        if len(destination) < 3 or destination[1] != "port":
            return []
        ports = destination[2]
    else:
        if len(args) >= 2 and args[-2] == "on":
            return []
        ports = args[-1]
    ports, _, protocol = ports.partition("/")
    if "proto" in args:
        i = args.index("proto") + 1
        if i == len(args):
            return []
        protocol = args[i]
    protocols = ("tcp", "udp") if protocol in ("", "any") else (protocol,)
    matches = set()
    for item in ports.split(","):
        span = re.fullmatch(r"([0-9]{1,5})(?::([0-9]{1,5}))?", item)
        if not span:
            continue
        low, high = int(span[1]), int(span[2] or span[1])
        if low == high:
            matches.update((low, p) for p in protocols if (low, p) in names)
        else:
            matches.update((n, p) for n, p in names if low <= n <= high and p in protocols)
    return [f"{port}/{proto} ({names[port, proto]})" for port, proto in sorted(matches)]


def matches_filters(filters, line, labels, scope, args):
    text = " ".join([line, *labels]).casefold()
    if any(term not in text for term in filters.get("q", "").casefold().split()):
        return False
    if filters.get("f_src"):
        base, _ = split_comment(args)
        src_index = base.index("from") + 1 if "from" in base else 0
        source = base[src_index] if 0 < src_index < len(base) else "any"
        query = filters["f_src"].strip()
        try:
            requested = ipaddress.ip_network(query, strict=False)
            network = ipaddress.ip_network(source, strict=False)
            matched = requested.version == network.version and requested.overlaps(network)
        except ValueError:
            matched = query.casefold() in source.casefold()
        if not matched:
            return False
    port, proto = filters.get("f_port", ""), filters.get("f_proto", "")
    if not (port or proto):
        return True
    if port and not re.fullmatch(r"[0-9]{1,5}", port):
        return False
    if scope:
        spans = scope.spans
    else:
        # Even where a rule is too complex to compare, its destination can
        # still be used for filtering if UFW gives an explicit port or protocol.
        base, _ = split_comment(args)
        protocol = base[base.index("proto") + 1] if "proto" in base[:-1] else ""
        dest = base[base.index("to") + 1:] if "to" in base else []
        if len(dest) >= 3 and dest[1] == "port":
            try:
                spans = port_ranges(dest[2], "" if protocol == "any" else protocol)
            except ValueError:
                spans = ()
        else:
            return not port and protocol == proto
    return any((not proto or proto == p) and (not port or lo <= int(port) <= hi) for p, lo, hi in spans)


def overlap_review(index, records):
    _, args, scope = records[index]
    if scope is None:
        return None
    peers = []
    for j, (other, other_args, other_scope) in enumerate(records):
        if j != index and other_scope:
            relation = overlap(scope, other_scope)
            if relation:
                effect = "different" if args[0] != other_args[0] else "same"
                peers.append([message("effect", relation, message(effect)), other])
    return peers


def dashboard(status, added, manage, filters):
    names = read_services()
    sockets, socket_error = read_listeners()
    profiles = read_profiles()
    records = [(line, args, scope_for(args, profiles)) for line, args in saved_rules(added)]
    counts = Counter(line for line, _, _ in records)
    rows = []
    for index, (line, args, scope) in enumerate(records):
        services = destination_services(args, names)
        if scope and not services:
            services = [f"{n}/{p} ({name})" for (n, p), name in sorted(names.items())
                        if any(q == p and lo <= n <= hi for q, lo, hi in scope.spans)]
        bound = [sock.label() for sock in sockets if scope and listener_matches(scope, sock)]
        if not matches_filters(filters, line, services + bound, scope, args):
            continue
        if not bound:
            key = ("outside_listener" if not scope or scope.direction != "in"
                   else "incomplete" if socket_error else "no_binding")
            bound = [message(key)]
        display, comment = rule_and_comment(line)
        if comment is None:
            base_args, comment = split_comment(args)
            if comment:
                display = shlex.join(["ufw", *base_args])
        rows.append(dict(rule=display, comment=comment or "", services=services, listeners=bound,
                         overlap=overlap_review(index, records),
                         key=fingerprint(line) if manage and args else None,
                         selectable=bool(manage and args and counts[line] == 1)))
    return dict(view="dashboard", status=status, inactive=status.splitlines()[0] == "Status: inactive",
                total=len(records), rows=rows, empty_report=added if not records else "",
                socket_error=socket_error, listeners=[sock.label() for sock in sorted(sockets)])


def apply_deletions(selected, added, run):
    expected = Counter(line for line, _ in saved_rules(added))
    results = []
    audit = []
    stopped = ""
    for line, args in selected.items():
        if stopped:
            outcome = "skipped"
        else:
            try:
                run(*args)
                observed = Counter(rule for rule, _ in saved_rules(run("show", "added")))
                expected[line] -= 1
                if observed[line]:
                    raise FormError(message("unchanged_rule"))
                outcome = "confirmed"
                if observed != +expected:
                    stopped = message("others_changed")
            except (OSError, FormError) as exc:
                outcome = "unconfirmed"
                stopped = str(exc)
            audit.append(f"{message(outcome)}: {shlex.join(['ufw', *args])}")
        results.append([message(outcome), line])
    heading = message("stopped" if stopped else "removed")
    return dict(view="batch_result", heading=heading, stopped=stopped, results=results,
                audit=heading + " | " + " | ".join(audit))


def review_page(args, token, added, change, removal_key):
    page = dict(view="review", token=token, command=shlex.join(["ufw", *args]), change=change,
                services=destination_services(args, read_services()))
    if change == "enable":
        page["saved"] = added
    if change == "delete":
        profiles = read_profiles()
        records = [(line, a, scope_for(a, profiles)) for line, a in saved_rules(added)]
        for index, (line, _, _) in enumerate(records):
            if fingerprint(line) == removal_key:
                page["overlap"] = overlap_review(index, records)
                break
    return page


def handle(request, run=ufw):
    method, fields = request["method"], request["fields"]
    if request["page"] == "dashboard" and method in {"GET", "POST"}:
        return dashboard(*read_state(run), request["manage"], fields)
    if request["page"] != "change" or method != "POST" or not request["manage"] or not request["user"]:
        raise FormError(message("err_permission"))
    # The CGI supplies a private configuration directory outside Webmin's document root.
    state_dir = Path(request["directory"])
    state_dir.mkdir(mode=0o700, parents=False, exist_ok=True)
    with closing(sqlite3.connect(state_dir / "reviews.sqlite", timeout=15)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS review (username TEXT PRIMARY KEY, token TEXT, expires INTEGER, snapshot TEXT, args TEXT)")
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        db.execute("DELETE FROM review WHERE expires <= ?", (now,))
        user = request["user"]
        step = fields.get("step")
        if step == "review":
            status, added = read_state(run)
            token = secrets.token_hex(32)
            if fields.get("change") == "delete_selected":
                selected = selected_deletions(fields, added)
                plan = {"deletions": selected}
                page = dict(view="batch_review", token=token,
                            commands=[shlex.join(["ufw", *a]) for a in selected.values()])
            else:
                plan = command(fields, status, added)
                removal_key = fields.get("rule") if fields.get("change") == "delete" else None
                page = review_page(plan, token, added, fields["change"], removal_key)
            db.execute("INSERT OR REPLACE INTO review VALUES (?, ?, ?, ?, ?)",
                       (user, token, now + 300, fingerprint(status + "\0" + added), json.dumps(plan)))
            db.commit()
            return page
        if step != "apply":
            raise FormError(message("err_review"))
        row = db.execute("SELECT token, snapshot, args FROM review WHERE username = ?", (user,)).fetchone()
        token = fields.get("token", "")
        if not row or not re.fullmatch("[0-9a-f]{64}", token) or not secrets.compare_digest(row[0], token):
            raise FormError(message("err_expired"))
        db.execute("DELETE FROM review WHERE username = ?", (user,))
        try:
            status, added = read_state(run)
            if fingerprint(status + "\0" + added) != row[1]:
                raise FormError(message("err_stale"))
            args = json.loads(row[2])
            if isinstance(args, dict):
                return apply_deletions(args["deletions"], added, run)
            output = run(*args)
        finally:
            # Serialise module writes and consume the review even when UFW reports an error.
            db.commit()
    return dict(view="result", output=output, audit=shlex.join(["ufw", *args]))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        request = json.load(sys.stdin)
        catalogue.update(request.get("messages", {}))
        page = handle(request)
    except (FormError, OSError, sqlite3.Error) as error:
        page = dict(view="error", error=str(error))
    print(json.dumps(page, ensure_ascii=True))
