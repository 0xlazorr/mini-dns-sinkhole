"""Thread-safe SQLite statistics logger for DNS queries per domain and per client."""

import sqlite3
import threading
import time
from pathlib import Path
from types import TracebackType


class StatsDB:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self._closed = False
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS queries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    client_ip TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    blocked INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_queries_domain ON queries(domain);
                CREATE INDEX IF NOT EXISTS idx_queries_client ON queries(client_ip);
                """
            )

    def __enter__(self) -> "StatsDB":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection idempotently."""
        with self._lock:
            if not self._closed:
                self.conn.close()
                self._closed = True

    def record(self, client_ip: str, domain: str, blocked: bool) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO queries (ts, client_ip, domain, blocked) VALUES (?, ?, ?, ?)",
                (time.time(), client_ip, domain, 1 if blocked else 0),
            )
            self.conn.commit()

    def top_domains(self, limit: int = 20) -> list[tuple[str, int]]:
        with self._lock:
            cur = self.conn.execute(
                "SELECT domain, COUNT(*) AS cnt FROM queries GROUP BY domain ORDER BY cnt DESC LIMIT ?",
                (limit,),
            )
            return cur.fetchall()

    def top_clients(self, limit: int = 20) -> list[tuple[str, int]]:
        with self._lock:
            cur = self.conn.execute(
                "SELECT client_ip, COUNT(*) AS cnt FROM queries GROUP BY client_ip ORDER BY cnt DESC LIMIT ?",
                (limit,),
            )
            return cur.fetchall()
