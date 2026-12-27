#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Migrate Eclipse auth profiles from local SQLite to PostgreSQL (Supabase).

Dry-run by default: prints only counts and usernames, never password hashes.
Use --apply with DATABASE_URL to copy profiles. Sessions are NOT migrated:
users simply sign in again on the new server. Always keep a backup of the
SQLite database file; --backup-json writes an additional JSON export that
contains PBKDF2 password hashes (not plaintext passwords) and must stay private.

Usage:
  python database/migrate_sqlite_to_pg.py --sqlite server/eclipse_auth.db
  python database/migrate_sqlite_to_pg.py --sqlite server/eclipse_auth.db --apply --backup-json backup.json
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = str(ROOT / "server")
if SERVER_DIR not in sys.path:
    sys.path.insert(0, SERVER_DIR)

import auth_server  # noqa: E402

PROFILE_COLUMNS = (
    "username", "email", "password_hash", "salt", "iterations", "game_name",
    "allowed_versions", "blocked", "created_at", "email_verified",
)
REQUIRED_COLUMNS = {
    "username", "email", "password_hash", "salt", "iterations", "game_name",
    "allowed_versions", "blocked", "created_at",
}


def read_sqlite_profiles(sqlite_path):
    sqlite_path = Path(sqlite_path)
    if not sqlite_path.is_file():
        raise FileNotFoundError("SQLite database not found: " + str(sqlite_path))
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    try:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(profiles)")}
        if not REQUIRED_COLUMNS.issubset(columns):
            raise RuntimeError("SQLite database has no compatible profiles table")
        rows = []
        for row in conn.execute("SELECT * FROM profiles ORDER BY id"):
            record = {column: row[column] for column in PROFILE_COLUMNS if column in columns}
            record.setdefault("email_verified", 1)
            rows.append(record)
        return rows
    finally:
        conn.close()


def export_backup(rows, path):
    payload = {
        "exportedAt": int(time.time()),
        "note": "Contains PBKDF2 password hashes (not plaintext). Keep this file private.",
        "profiles": rows,
    }
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass


def load_existing_identities(conn):
    usernames = set()
    emails = set()
    for row in conn.execute("SELECT username, email FROM profiles").fetchall():
        usernames.add(str(row["username"]).lower())
        if row["email"]:
            emails.add(str(row["email"]).lower())
    return usernames, emails


def plan_migration(rows, existing_usernames, existing_emails):
    """Returns (rows_to_insert, skipped). Case-insensitive username/email checks."""
    planned = []
    skipped = []
    seen_usernames = set(existing_usernames)
    seen_emails = set(existing_emails)
    for row in rows:
        username = str(row["username"]).lower()
        email = (row.get("email") or "").strip().lower()
        if username in seen_usernames or (email and email in seen_emails):
            skipped.append({"username": row["username"], "reason": "already_exists"})
            seen_usernames.add(username)
            if email:
                seen_emails.add(email)
            continue
        planned.append(row)
        seen_usernames.add(username)
        if email:
            seen_emails.add(email)
    return planned, skipped


def apply_migration(conn, rows):
    """Inserts profiles using ? placeholders (translated by auth_server.CompatConn for PostgreSQL)."""
    inserted = 0
    for row in rows:
        conn.execute(
            "INSERT INTO profiles(username,email,password_hash,salt,iterations,game_name,allowed_versions,blocked,created_at,email_verified,verify_code_hash,verify_expires,verify_attempts,verify_sent_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,NULL,NULL,0,NULL)",
            (
                row["username"], row.get("email"), row["password_hash"], row["salt"], int(row["iterations"]),
                row["game_name"], row["allowed_versions"], int(row.get("blocked") or 0), int(row["created_at"]),
                int(row.get("email_verified", 1)),
            ),
        )
        inserted += 1
    conn.commit()
    return inserted


def main():
    parser = argparse.ArgumentParser(description="Migrate Eclipse auth profiles from SQLite to PostgreSQL.")
    parser.add_argument("--sqlite", default=str(ROOT / "server" / "eclipse_auth.db"))
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""))
    parser.add_argument("--apply", action="store_true", help="Actually write profiles into PostgreSQL.")
    parser.add_argument("--backup-json", default=None, help="Write a JSON backup of SQLite profiles (contains hashes).")
    args = parser.parse_args()

    rows = read_sqlite_profiles(args.sqlite)
    print("SQLite profiles found: %d" % len(rows))
    if args.backup_json:
        export_backup(rows, args.backup_json)
        print("Backup written: %s (contains password hashes; keep private)" % args.backup_json)

    if not args.apply:
        for row in rows:
            print("  - %s (versions=%s, blocked=%s)" % (
                row["username"], row["allowed_versions"], "yes" if row["blocked"] else "no"))
        print("Dry run only. Re-run with --apply and DATABASE_URL to migrate profiles.")
        print("Sessions are not migrated; users sign in again on the cloud server.")
        return

    if not args.database_url:
        raise SystemExit("DATABASE_URL or --database-url is required with --apply")
    os.environ["DATABASE_URL"] = args.database_url
    auth_server.init_db()
    with auth_server.db_connect() as conn:
        existing_users, existing_emails = load_existing_identities(conn)
        planned, skipped = plan_migration(rows, existing_users, existing_emails)
        inserted = apply_migration(conn, planned)
    print("Inserted: %d, skipped: %d. Sessions are not migrated; users sign in again." % (inserted, len(skipped)))


if __name__ == "__main__":
    main()
