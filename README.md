# mini-dns-sinkhole

Asyncio UDP/TCP DNS sinkhole with domain suffix blocklists and SQLite stats.

## Architecture

Parses DNS wire packets including RFC 1035 compression pointers, blocks listed domains and subdomains with 0.0.0.0 (A) or empty NOERROR (AAAA), honors upstream RR TTLs in memory without caching error or truncated responses, truncates oversized UDP responses for non-EDNS0 clients, falls back to TCP on truncated UDP replies, serves both UDP and TCP DNS listeners, and records client and domain statistics in SQLite.

## Usage & Verification

```bash
python server.py --host 127.0.0.1 --port 5353 --upstream 1.1.1.1:53 --blocklist hosts.txt --db stats.db
pytest -q tests/test_dns.py
```
