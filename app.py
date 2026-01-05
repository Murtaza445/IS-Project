import streamlit as st
import sqlite3
import hashlib
from datetime import datetime
import pandas as pd
import os
from cryptography.fernet import Fernet, InvalidToken
import csv
import io
import time

DB_PATH = "hospital.db"
FERNET_KEY_FILE = "fernet.key"

# ---------- Utilities ----------
def sha256(s: str):
    return hashlib.sha256(s.encode('utf-8')).hexdigest()

def get_db_connection():
    try:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception as e:
        st.error(f"DB connection error: {e}")
        raise

def get_fernet():
    if os.path.exists(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, 'rb') as f:
            key = f.read()
        return Fernet(key)
    return None

# data masking helpers
def mask_name(name: str):
    # ANON_<4digits> based on stable hash last 4 digits
    if not name:
        return ""
    h = sha256(name)
    return f"ANON_{h[-4:]}"

def mask_contact(contact: str):
    if not contact:
        return ""
    # keep last 4 digits, mask rest
    digits = ''.join(filter(str.isdigit, contact))
    last4 = digits[-4:] if len(digits)>=4 else digits
    return f"XXX-XXX-{last4}"

# logging
def write_log(conn, user_id, role, action, details=""):
    cur = conn.cursor()
    cur.execute("INSERT INTO logs (user_id, role, action, timestamp, details) VALUES (?, ?, ?, ?, ?)",
                (user_id, role, action, datetime.utcnow().isoformat(), details))
    conn.commit()

# fetch user by username
def fetch_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cur.fetchone()

# anonymize patient record (fill anonymized fields and optionally encrypt)
def anonymize_patient(conn, patient_row, fernet=None, user_id=None, role=None):
    cur = conn.cursor()
    pid = patient_row["patient_id"]
    name = patient_row["name"]
    contact = patient_row["contact"]
    anon_name = mask_name(name)
    anon_contact = mask_contact(contact)
    enc_name = None
    enc_contact = None
    if fernet:
        enc_name = fernet.encrypt(name.encode('utf-8'))
        enc_contact = fernet.encrypt(contact.encode('utf-8'))
    cur.execute("""
        UPDATE patients
        SET anonymized_name = ?, anonymized_contact = ?, encrypted_name = ?, encrypted_contact = ?
        WHERE patient_id = ?
    """, (anon_name, anon_contact, enc_name, enc_contact, pid))
    conn.commit()
    if user_id is not None:
        write_log(conn, user_id, role, "anonymize_patient", f"patient_id={pid}")
    return True

# export logs to CSV bytes
def logs_to_csv_bytes(df: pd.DataFrame):
    buffer = io.StringIO()
    df.to_csv(buffer, index=False)
    return buffer.getvalue().encode('utf-8')

# small decorator-like check for role-based actions (in-code checks suffice)
def require_role(required_roles):
    def decorator(func):
        def wrapper(*args, **kwargs):
            role = st.session_state.get("role")
            if role not in required_roles:
                st.error("Unauthorized: your role does not permit this action.")
                return None
            return func(*args, **kwargs)
        return wrapper
    return decorator

# ---------- Streamlit UI ----------
st.set_page_config(page_title="GDPR Mini Hospital Dashboard", layout="wide")

if "login" not in st.session_state:
    st.session_state.login = False
if "username" not in st.session_state:
    st.session_state.username = ""
if "user_id" not in st.session_state:
    st.session_state.user_id = None
if "role" not in st.session_state:
    st.session_state.role = None
if "start_time" not in st.session_state:
    st.session_state.start_time = time.time()

conn = get_db_connection()
fernet = get_fernet()

st.title("GDPR-Compliant Mini Hospital Management Dashboard")

# --- Login page ---
if not st.session_state.login:
    st.subheader("Login")
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")
    if st.button("Login"):
        user = fetch_user(conn, username)
        if user and user["password_hash"] == sha256(password):
            st.session_state.login = True
            st.session_state.username = username
            st.session_state.user_id = user["user_id"]
            st.session_state.role = user["role"]
            write_log(conn, user["user_id"], user["role"], "login", f"User {username} logged in")
            st.rerun()
        else:
            st.error("Invalid credentials")
    st.info("Use seeded accounts: admin/admin123, drbob/doc123, alice_recep/rec123")
    st.stop()

# --- Logged-in UI ---
username = st.session_state.username
role = st.session_state.role
user_id = st.session_state.user_id

st.sidebar.markdown(f"**User:** {username}  \n**Role:** {role}")
if st.sidebar.button("Logout"):
    write_log(conn, user_id, role, "logout", f"{username} logged out")
    for k in ["login","username","user_id","role"]:
        st.session_state[k] = False if k=="login" else ""
    st.rerun()

# show uptime and last sync
uptime = time.time() - st.session_state.start_time
cur = conn.cursor()
cur.execute("SELECT value FROM meta WHERE key='last_sync'")
last_sync = cur.fetchone()
last_sync_display = last_sync[0] if last_sync else "N/A"
st.sidebar.markdown(f"**Uptime:** {int(uptime)}s")
st.sidebar.markdown(f"**Last sync:** {last_sync_display}")

# role-specific pages
tabs = st.tabs(["Dashboard","Patients","Logs","Admin Tools"]) if role == "admin" else st.tabs(["Dashboard","Patients"])

with tabs[0]:
    st.header("Dashboard")
    st.write("Welcome,", username)
    # basic stats
    try:
        df_pat = pd.read_sql_query("SELECT * FROM patients", conn)
        st.metric("Total patients", len(df_pat))
        # show counts of anonymized vs not
        anon_count = df_pat['anonymized_name'].notnull().sum()
        st.metric("Anonymized records", int(anon_count))
    except Exception as e:
        st.error(f"Error fetching patients: {e}")

with tabs[1]:
    st.header("Patients")
    # behaviour differs by role:
    if role == "admin":
        st.write("Admin can view raw & anonymized data.")
        view_mode = st.radio("View mode", ["Raw data", "Anonymized"])
        if view_mode == "Raw data":
            df = pd.read_sql_query("SELECT patient_id, name, contact, diagnosis, date_added, anonymized_name, anonymized_contact FROM patients", conn)
            st.dataframe(df)
        else:
            df = pd.read_sql_query("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis, date_added FROM patients", conn)
            st.dataframe(df)

        st.markdown("---")
        # Admin actions: anonymize all, decrypt (if Fernet present), export
        if st.button("Anonymize all patients (mask + optional encrypt)"):
            # iterate and anonymize
            cur = conn.cursor()
            cur.execute("SELECT * FROM patients")
            rows = cur.fetchall()
            for r in rows:
                anonymize_patient(conn, r, fernet=fernet, user_id=user_id, role=role)
            st.success("All patient records anonymized. Check logs for details.")
        if fernet:
            st.write("Fernet is available for reversible encryption (bonus).")
            if st.button("Try decrypting a patient (Admin only)"):
                pid = st.number_input("Patient ID to decrypt", min_value=1, value=1, step=1)
                cur.execute("SELECT encrypted_name, encrypted_contact FROM patients WHERE patient_id = ?", (pid,))
                rr = cur.fetchone()
                if rr and rr["encrypted_name"]:
                    try:
                        dec_name = fernet.decrypt(rr["encrypted_name"]).decode('utf-8')
                        dec_contact = fernet.decrypt(rr["encrypted_contact"]).decode('utf-8')
                        st.success(f"Decrypted: {dec_name} / {dec_contact}")
                        write_log(conn, user_id, role, "decrypt_patient", f"patient_id={pid}")
                    except InvalidToken:
                        st.error("Failed to decrypt (invalid token).")
                else:
                    st.info("No encrypted data for this patient.")
        # export patients
        if st.button("Export anonymized patients (CSV)"):
            df = pd.read_sql_query("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis, date_added FROM patients", conn)
            csv_bytes = df.to_csv(index=False).encode('utf-8')
            st.download_button("Download CSV", csv_bytes, file_name="patients_anonymized.csv")
    elif role == "doctor":
        st.write("Doctors see anonymized patient data only.")
        df = pd.read_sql_query("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis, date_added FROM patients", conn)
        st.dataframe(df)
        # view patient details (anonymized)
        pid = st.number_input("Enter Patient ID to view details (anonymized)", min_value=1, value=1, step=1)
        cur = conn.cursor()
        cur.execute("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis, date_added FROM patients WHERE patient_id = ?", (pid,))
        r = cur.fetchone()
        if r:
            st.json(dict(r))
            write_log(conn, user_id, role, "view_patient", f"patient_id={pid}")
        else:
            st.info("Patient not found.")
    elif role == "receptionist":
        st.write("Receptionist: can add/edit records but cannot view sensitive data (masked).")
        # add patient
        with st.form("add_patient"):
            st.subheader("Add new patient")
            name = st.text_input("Full name")
            contact = st.text_input("Contact number")
            diag = st.text_area("Diagnosis")
            submitted = st.form_submit_button("Add patient")
            if submitted:
                try:
                    cur = conn.cursor()
                    cur.execute("""
                        INSERT INTO patients (name, contact, diagnosis, date_added)
                        VALUES (?, ?, ?, ?)
                    """, (name, contact, diag, datetime.utcnow().isoformat()))
                    conn.commit()
                    write_log(conn, user_id, role, "add_patient", f"name={name}")
                    st.success("Patient added.")
                except Exception as e:
                    st.error(f"Failed to add patient: {e}")

        st.markdown("---")
        # edit patient but not view raw fields
        st.subheader("Edit patient (masked view)")
        df_masked = pd.read_sql_query("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis, date_added FROM patients", conn)
        st.dataframe(df_masked)
        pid = st.number_input("Patient ID to edit", min_value=1, value=1, step=1, key="edit_pid")
        cur = conn.cursor()
        cur.execute("SELECT patient_id, anonymized_name, anonymized_contact, diagnosis FROM patients WHERE patient_id = ?", (pid,))
        row = cur.fetchone()
        if row:
            new_diag = st.text_area("Diagnosis", value=row["diagnosis"] if "diagnosis" in row.keys() else "")
            if st.button("Update diagnosis"):
                try:
                    cur.execute("UPDATE patients SET diagnosis = ? WHERE patient_id = ?", (new_diag, pid))
                    conn.commit()
                    write_log(conn, user_id, role, "update_patient", f"patient_id={pid}, diagnosis_updated")
                    st.success("Diagnosis updated.")
                except Exception as e:
                    st.error(f"Update failed: {e}")
        else:
            st.info("Select a valid patient id to edit.")

with (tabs[2] if role == "admin" else tabs[1]):
    if role == "admin":
        st.header("Integrity Audit Log (Admin)")
        try:
            df_logs = pd.read_sql_query("SELECT log_id, user_id, role, action, timestamp, details FROM logs ORDER BY timestamp DESC", conn)
            st.dataframe(df_logs)
            if st.button("Export logs (CSV)"):
                cb = logs_to_csv_bytes(df_logs)
                st.download_button("Download Logs CSV", cb, file_name="audit_logs.csv")
        except Exception as e:
            st.error(f"Failed to load logs: {e}")
    else:
        # for doctor/receptionist, this tab is Patients (already used)
        pass

# Admin Tools additional tab (hidden for non-admin)
if role == "admin":
    with tabs[3]:
        st.header("Admin Tools")
        st.write("Database maintenance & backups")
        if st.button("Backup DB to CSV (patients)"):
            try:
                df = pd.read_sql_query("SELECT * FROM patients", conn)
                csv_bytes = df.to_csv(index=False).encode('utf-8')
                st.download_button("Download patients backup", csv_bytes, file_name="patients_backup.csv")
                write_log(conn, user_id, role, "backup_patients", "exported patients CSV")
            except Exception as e:
                st.error(f"Backup failed: {e}")

        st.markdown("---")
        st.write("Data retention / delete (GDPR-style - manual here)")
        if st.button("Delete patients older than 365 days (example retention)"):
            try:
                cutoff = (datetime.utcnow()).isoformat()
                # NOTE: for demo, do not delete real entries; this is an example using date_added
                # In production, compute proper cutoff. Here we simulate no-op and log action.
                write_log(conn, user_id, role, "data_retention_run", "delete older than 365 days (simulated/no-op)")
                st.info("Data retention executed (simulated). Check logs.")
            except Exception as e:
                st.error(f"Retention run failed: {e}")

# ensure DB committed and closed gracefully on stop
conn.close()
