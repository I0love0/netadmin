import aiosqlite
import os
from contextlib import asynccontextmanager

DB_PATH = os.getenv("DB_PATH", "/app/db/netadmin.db")

@asynccontextmanager
async def get_db():
    async with aiosqlite.connect(DB_PATH) as db:
        yield db

async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript("""
        CREATE TABLE IF NOT EXISTS subnets (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            cidr    TEXT NOT NULL UNIQUE,
            label   TEXT,
            color   TEXT DEFAULT '#3b82f6',
            created TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS hosts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ip          TEXT NOT NULL UNIQUE,
            mac         TEXT,
            hostname    TEXT,
            vendor      TEXT,
            os_family   TEXT,
            os_detail   TEXT,
            subnet_id   INTEGER REFERENCES subnets(id),
            status      TEXT DEFAULT 'up',
            last_seen   TEXT DEFAULT (datetime('now')),
            notes       TEXT,
            icon        TEXT DEFAULT 'server'
        );

        CREATE TABLE IF NOT EXISTS ports (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id   INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
            port      INTEGER,
            protocol  TEXT,
            state     TEXT,
            service   TEXT,
            version   TEXT,
            scanned   TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS vulns (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id     INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
            cve_id      TEXT,
            severity    TEXT,
            description TEXT,
            port        INTEGER,
            found       TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS ssh_credentials (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id     INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
            username    TEXT NOT NULL,
            auth_type   TEXT NOT NULL CHECK(auth_type IN ('password','key')),
            secret_enc  TEXT,
            key_path    TEXT,
            label       TEXT,
            created     TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT NOT NULL UNIQUE,
            role        TEXT DEFAULT 'viewer',
            cert_cn     TEXT,
            active      INTEGER DEFAULT 1,
            created     TEXT DEFAULT (datetime('now'))
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_cert_cn ON users(cert_cn);

        CREATE TABLE IF NOT EXISTS scan_history (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id   INTEGER REFERENCES hosts(id),
            scan_type TEXT,
            result    TEXT,
            started   TEXT DEFAULT (datetime('now')),
            finished  TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    TEXT DEFAULT (datetime('now')),
            cert_cn      TEXT,
            role         TEXT,
            method       TEXT,
            path         TEXT,
            body_summary TEXT,
            ip_src       TEXT,
            status_code  INTEGER,
            duration_ms  REAL
        );
        """)
        await db.commit()
