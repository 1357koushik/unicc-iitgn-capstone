"""Regression test: Store must handle concurrent reads from multiple threads."""
from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from threat_retrieval_engine.store.reader import Store


def _make_mini_store(tmp_path):
    db_path = tmp_path / "store.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO meta VALUES ('build_id', 'test-build')")
    conn.execute(
        "CREATE TABLE cve (cve_id TEXT PRIMARY KEY, searchable INTEGER, description TEXT, "
        "aliases TEXT, cvss_score REAL, kev INTEGER, epss REAL, sources TEXT)"
    )
    rows = [
        (f"CVE-2024-{1000 + i}", 1, f"Vulnerability {i}", "[]", 7.5, 0, 0.1, "[]")
        for i in range(40)
    ]
    conn.executemany("INSERT INTO cve VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()
    return tmp_path


def test_store_concurrent_reads_and_direct_db_access(tmp_path):
    build_dir = _make_mini_store(tmp_path)
    n_threads = 8
    barrier = threading.Barrier(n_threads)

    with Store.open(build_dir) as store:
        def worker(tid: int) -> tuple[int, int]:
            barrier.wait(timeout=5)
            conn_id = id(store._db)
            hits = 0
            for j in range(60):
                cid = f"CVE-2024-{1000 + ((tid * 7 + j) % 40)}"
                # Exercise both Store API and direct store._db access used by v2/retriever.py & v2/texts.py.
                row = store.get(cid, columns=("cve_id", "description"))
                assert row is not None and row["cve_id"] == cid
                many = store.get_many([cid, "CVE-2024-1001"], columns=("cve_id",))
                assert cid in many
                raw = store._db.execute(
                    "SELECT searchable FROM cve WHERE cve_id = ?", (cid,)
                ).fetchone()
                assert raw == (1,)
                hits += 1
            return hits, conn_id

        with ThreadPoolExecutor(max_workers=n_threads) as pool:
            results = list(pool.map(worker, range(n_threads)))

        assert [h for h, _ in results] == [60] * n_threads
        assert len({cid for _, cid in results}) == n_threads

    with pytest.raises(sqlite3.ProgrammingError):
        _ = store.get("CVE-2024-1000")
