# mini-dns-sinkhole

Asyncio UDP/TCP DNS sinkhole with domain suffix blocklists and SQLite stats.

## Architecture

Parses DNS wire packets including RFC 1035 compression pointers, blocks listed domains and subdomains with 0.0.0.0 (A) or empty NOERROR (AAAA), honors upstream RR TTLs in memory, falls back to TCP on truncated UDP replies, and records client and domain statistics in SQLite.

## Usage & Verification

```bash
pytest -q tests/test_dns.py
```
