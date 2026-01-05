import sqlite3
import hashlib
import os
from cryptography.fernet import Fernet
from datetime import datetime

DB_PATH = "hospital.db"
FERNET_KEY_FILE = "fernet.key"

def sha256(s: str):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()

def create_tables(conn):
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','doctor','receptionist'))
    );""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS patients (
        patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        contact TEXT,
        diagnosis TEXT,
        anonymized_name TEXT,
        anonymized_contact TEXT,
        encrypted_name BLOB,
        encrypted_contact BLOB,
        date_added TEXT NOT NULL
    );""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        role TEXT,
        action TEXT,
        timestamp TEXT,
        details TEXT,
        FOREIGN KEY(user_id) REFERENCES users(user_id)
    );""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT
    );""")
    conn.commit()

def seed_users(conn):
    users = [
        ('admin', 'admin123', 'admin'),
        ('drbob', 'doc123', 'doctor'),
        ('alice_recep', 'rec123', 'receptionist'),
    ]
    cur = conn.cursor()
    for username, pwd, role in users:
        pw_hash = sha256(pwd)
        try:
            cur.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                        (username, pw_hash, role))
        except sqlite3.IntegrityError:
            pass
    conn.commit()

def seed_patients(conn):
    cur = conn.cursor()
    # add only if empty
    cur.execute("SELECT COUNT(*) FROM patients")
    if cur.fetchone()[0] > 0:
        return
    sample = [
        ("John Doe", "555-123-4567", "Hypertension"),
        ("Mary Jane", "555-987-6543", "Diabetes"),
        ("Ahmed Ali", "555-222-3333", "Asthma")
    ]
    for name, contact, diag in sample:
        cur.execute("""
        INSERT INTO patients (name, contact, diagnosis, date_added)
        VALUES (?, ?, ?, ?)
        """, (name, contact, diag, datetime.utcnow().isoformat()))
    conn.commit()

def create_fernet_key():
    if os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, 'rb') as f:
            key = f.read()
        return key
    key = Fernet.generate_key()
    with open(FERNET_KEY_FILE, 'wb') as f:
        f.write(key)
    return key

def set_meta(conn, key, value):
    cur = conn.cursor()
    cur.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value))
    conn.commit()

def main():
    conn = sqlite3.connect(DB_PATH)
    create_tables(conn)
    seed_users(conn)
    seed_patients(conn)
    fernet_key = create_fernet_key()
    # store last_sync or fernet presence in meta
    set_meta(conn, 'fernet_key_present', 'yes')
    set_meta(conn, 'last_sync', datetime.utcnow().isoformat())
    conn.close()
    print("Initialized DB: hospital.db and fernet.key created (if absent).")
    print("Seeded users: admin/drbob/alice_recep with passwords admin123/doc123/rec123")

if __name__ == "__main__":
    main()
