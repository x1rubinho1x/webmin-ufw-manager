"""Read-only interpretation of UFW port rules and local socket bindings."""

import configparser
import ipaddress
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

from messages import message


def split_comment(args):
    if len(args) >= 2 and args[-2] == "comment":
        return args[:-2], args[-1]
    return args, ""


def port_ranges(expression, protocol=""):
    spans = []
    for group in expression.split("|"):
        ports, _, suffix = group.partition("/")
        if suffix and protocol and suffix != protocol:
            raise ValueError
        protocols = (suffix or protocol,) if suffix or protocol else ("tcp", "udp")
        for item in ports.split(","):
            match = re.fullmatch(r"([0-9]{1,5})(?::([0-9]{1,5}))?", item)
            if not match:
                raise ValueError
            lo, hi = int(match[1]), int(match[2] or match[1])
            if not 1 <= lo <= hi <= 65535 or any(p not in ("tcp", "udp") for p in protocols):
                raise ValueError
            spans.extend((p, lo, hi) for p in protocols)
    merged = []
    for proto, lo, hi in sorted(spans):
        if merged and proto == merged[-1][0] and lo <= merged[-1][2] + 1:
            merged[-1] = (proto, merged[-1][1], max(hi, merged[-1][2]))
        else:
            merged.append((proto, lo, hi))
    return tuple(merged)


def read_profiles(directory=Path("/etc/ufw/applications.d")):
    profiles = {}
    try:
        files = sorted(directory.iterdir())
    except OSError:
        return profiles
    for path in files:
        if not re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", path.name) or path.suffix in {".bak", ".dpkg-old", ".dpkg-dist"}:
            continue
        config = configparser.ConfigParser(interpolation=None)
        try:
            with path.open(encoding="utf8") as handle:
                config.read_file(handle)
            for name in config.sections():
                try:
                    spans = port_ranges(config.get(name, "ports", fallback=""))
                except ValueError:
                    continue
                # Ambiguous local definitions cannot establish the profile's coverage.
                profiles[name] = spans if name not in profiles or profiles[name] == spans else ()
        except (OSError, UnicodeError, configparser.Error):
            continue
    return profiles


class Scope(NamedTuple):
    direction: str
    interface: str
    source: object
    destination: object
    spans: tuple

    def families(self):
        return {f for f in (4, 6) if all(n is None or n.version == f for n in (self.source, self.destination))}


def scope_for(args, profiles):
    """Consume the entire rule grammar we model; leave other rules unclassified."""
    tokens, _ = split_comment(args)
    if not tokens or tokens[0] not in ("allow", "deny", "reject", "limit"):
        return None
    rest = iter(tokens[1:])
    direction, interface = "in", ""
    src = dst = None
    port = proto = ""
    try:
        token = next(rest, None)
        if token in ("in", "out"):
            direction, token = token, next(rest, None)
        if token == "on":
            interface, token = next(rest), next(rest, None)
        while token is not None:
            if token == "proto":
                proto = next(rest)
                if proto not in ("tcp", "udp", "any"):
                    return None
            elif token in ("from", "to"):
                side, addr = token, next(rest)
                net = None if addr == "any" else ipaddress.ip_network(addr, strict=False)
                if side == "from":
                    src = net
                else:
                    dst = net
                token = next(rest, None)
                if token in ("app", "port"):
                    if side == "from":
                        return None
                    port = next(rest)
                else:
                    continue
            elif not port and token not in ("log", "log-all", "port", "app"):
                port = token
            else:
                return None
            token = next(rest, None)
        if not port:
            return None
        if port in profiles:
            spans = tuple(s for s in profiles[port] if proto in ("", "any", s[0]))
        else:
            spans = port_ranges(port, "" if proto == "any" else proto)
        return Scope(direction, interface, src, dst, spans) if spans else None
    except (ValueError, StopIteration):
        return None


def port_intersection(left, right):
    return [(p, max(lo, a), min(hi, b)) for p, lo, hi in left for q, a, b in right
            if p == q and max(lo, a) <= min(hi, b)]


def remaining_ports(spans, shared):
    remaining = []
    for proto, lo, hi in spans:
        start = lo
        for p, a, b in shared:
            if p != proto or b < start or a > hi:
                continue
            if a > start:
                remaining.append((proto, start, a - 1))
            start = b + 1
        if start <= hi:
            remaining.append((proto, start, hi))
    return remaining


def display_ports(spans):
    return ", ".join(f"{lo}/{p}" if lo == hi else f"{lo}:{hi}/{p}" for p, lo, hi in spans)


def covers(outer, inner):
    return (inner.families() <= outer.families()
            and (not outer.interface or outer.interface == inner.interface)
            and all(a is None or (b is not None and b.subnet_of(a)) or (a.prefixlen == 0 and inner.families() == {a.version})
                    for a, b in ((outer.source, inner.source), (outer.destination, inner.destination)))
            and all(any(p == q and a <= lo <= hi <= b for q, a, b in outer.spans) for p, lo, hi in inner.spans))


def overlap(left, right):
    if left.direction != right.direction or not left.families() & right.families():
        return None
    if left.interface and right.interface and left.interface != right.interface:
        return None
    if any(a and b and not a.overlaps(b) for a, b in ((left.source, right.source), (left.destination, right.destination))):
        return None
    shared = port_intersection(left.spans, right.spans)
    if not shared:
        return None
    wider, narrower = covers(left, right), covers(right, left)
    relation = {(True, True): "equal", (True, False): "broader",
                (False, True): "narrower", (False, False): "partial"}[wider, narrower]
    details = [message("port_match", message(relation), display_ports(shared))]
    for label, spans in (("only_this", left.spans), ("only_other", right.spans)):
        extra = remaining_ports(spans, shared)
        if extra:
            details.append(message(label, display_ports(extra)))
    if left.source != right.source:
        details.append(message("sources", left.source or message("any"), right.source or message("any")))
    if left.destination != right.destination:
        details.append(message("destinations", left.destination or message("any"), right.destination or message("any")))
    if left.interface != right.interface:
        details.append(message("interfaces", left.interface or message("any"), right.interface or message("any")))
    return ". ".join(details)


class Listener(NamedTuple):
    proto: str
    port: int
    address: str
    family: int
    processes: str

    def label(self):
        addr = self.address
        if addr in ("*", "0.0.0.0", "::"):
            scope = message("addresses", self.family)
        elif ipaddress.ip_address(addr.split("%")[0]).is_loopback:
            scope = message("loopback")
        else:
            scope = message("specific")
        bind = f"[{addr}]" if ":" in addr else addr
        return message("binding", self.proto.upper(), bind, self.port, scope, self.processes)


def parse_sockets(output, family):
    sockets = []
    for line in output.splitlines():
        fields = line.split(None, 6)
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            continue
        addr, _, port = fields[4].rpartition(":")
        addr = addr.replace("[", "").replace("]", "")
        try:
            if addr != "*":
                ipaddress.ip_address(addr.split("%")[0])
            if not 0 < int(port) <= 65535:
                continue
        except ValueError:
            continue
        owners = re.findall(r'\("([^"]+)",pid=([0-9]+)', fields[6] if len(fields) == 7 else "")
        processes = ", ".join(dict.fromkeys(message("process", name, pid) for name, pid in owners))
        sockets.append(Listener(fields[0], int(port), addr, family, processes or message("no_process")))
    return sockets


def read_listeners():
    sockets, errors = [], []
    for family in (4, 6):
        try:
            result = subprocess.run(["/usr/bin/ss", "-H", "-lntup", f"-{family}"], capture_output=True,
                                    stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace", timeout=5,
                                    env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, check=True)
            sockets.extend(parse_sockets(result.stdout, family))
        except (OSError, subprocess.SubprocessError):
            errors.append(message("family_unavailable", family))
    return sockets, ". ".join(errors)


def listener_matches(scope, socket):
    if scope.direction != "in" or socket.family not in scope.families():
        return False
    if scope.destination and socket.address not in ("*", "::", "0.0.0.0"):
        if ipaddress.ip_address(socket.address.split("%")[0]) not in scope.destination:
            return False
    return any(socket.proto == p and lo <= socket.port <= hi for p, lo, hi in scope.spans)
