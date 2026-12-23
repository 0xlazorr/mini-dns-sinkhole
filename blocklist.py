"""Blocklist loader, allowlist override, and domain suffix matcher."""

import ipaddress
from pathlib import Path

IGNORED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
}


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


class Blocklist:
    def __init__(
        self,
        domains: set[str] | None = None,
        allowlist: set[str] | None = None,
    ) -> None:
        self.domains: set[str] = {d.lower().strip(".") for d in (domains or set()) if d.strip(".")}
        self.allowlist: set[str] = {d.lower().strip(".") for d in (allowlist or set()) if d.strip(".")}

    @classmethod
    def from_hosts_file(cls, path: str | Path, allowlist: set[str] | None = None) -> "Blocklist":
        domains: set[str] = set()
        for raw in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            candidates = parts[1:] if _is_ip(parts[0]) else parts[:1]
            for token in candidates:
                domain = token.lower().strip(".")
                if domain and domain not in IGNORED_HOSTS and not _is_ip(domain):
                    domains.add(domain)
        return cls(domains, allowlist=allowlist)

    def allow(self, domain: str) -> None:
        self.allowlist.add(domain.lower().strip("."))

    def block(self, domain: str) -> None:
        self.domains.add(domain.lower().strip("."))

    def is_blocked(self, qname: str) -> bool:
        name = qname.lower().strip(".")
        if not name:
            return False
        parts = name.split(".")
        # Explicit allowlist on exact name or parent overrides blocklist
        for i in range(len(parts)):
            if ".".join(parts[i:]) in self.allowlist:
                return False
        for i in range(len(parts)):
            if ".".join(parts[i:]) in self.domains:
                return True
        return False
