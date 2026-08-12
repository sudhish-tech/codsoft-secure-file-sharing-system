from flask import Flask, render_template, request, redirect, url_for, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
import sqlite3
import os
import io
import secrets
import time

app = Flask(__name__)

app.secret_key = "change-this-secret-key"

DATABASE = "filesharing.db"
UPLOAD_FOLDER = "encrypted_files"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# -----------------------------
# Encryption key
# -----------------------------

KEY_FILE = "secret.key"

if not os.path.exists(KEY_FILE):
    key = Fernet.generate_key()

    with open(KEY_FILE, "wb") as f:
        f.write(key)
else:
    with open(KEY_FILE, "rb") as f:
        key = f.read()

cipher = Fernet(key)


# -----------------------------
# Database
# -----------------------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():

    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            owner_id INTEGER NOT NULL,
            token TEXT,
            expires_at INTEGER
        )
    """)

    conn.commit()

    # Create admin account
    admin = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        ("admin",)
    ).fetchone()

    if not admin:

        password = generate_password_hash("admin123")

        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("admin", password, "admin")
        )

        conn.commit()

    conn.close()


# -----------------------------
# Home
# -----------------------------

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# -----------------------------
# Register
# -----------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        if not username or not password:
            return "Username and password are required."

        hashed_password = generate_password_hash(password)

        conn = get_db()

        try:

            conn.execute(
                """
                INSERT INTO users (username, password, role)
                VALUES (?, ?, ?)
                """,
                (username, hashed_password, "user")
            )

            conn.commit()

        except sqlite3.IntegrityError:

            conn.close()

            return "Username already exists."

        conn.close()

        return redirect(url_for("login"))

    return render_template("register.html")


# -----------------------------
# Login
# -----------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("dashboard"))

        return "Invalid username or password."

    return render_template("login.html")


# -----------------------------
# Dashboard
# -----------------------------

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    if session["role"] == "admin":

        files = conn.execute("""
            SELECT files.*, users.username
            FROM files
            JOIN users ON files.owner_id = users.id
        """).fetchall()

    else:

        files = conn.execute("""
            SELECT * FROM files
            WHERE owner_id = ?
        """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        files=files
    )


# -----------------------------
# Upload
# -----------------------------

@app.route("/upload", methods=["POST"])
def upload():

    if "user_id" not in session:
        return redirect(url_for("login"))

    file = request.files.get("file")

    if not file or file.filename == "":
        return "No file selected."

    original_filename = os.path.basename(file.filename)

    data = file.read()

    # Encrypt file
    encrypted_data = cipher.encrypt(data)

    stored_name = secrets.token_hex(16) + ".enc"

    stored_path = os.path.join(
        UPLOAD_FOLDER,
        stored_name
    )

    with open(stored_path, "wb") as f:
        f.write(encrypted_data)

    conn = get_db()

    conn.execute(
        """
        INSERT INTO files
        (filename, stored_name, owner_id)
        VALUES (?, ?, ?)
        """,
        (
            original_filename,
            stored_name,
            session["user_id"]
        )
    )

    conn.commit()
    conn.close()

    return redirect(url_for("dashboard"))


# -----------------------------
# Download
# -----------------------------

@app.route("/download/<int:file_id>")
def download(file_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    file = conn.execute(
        "SELECT * FROM files WHERE id = ?",
        (file_id,)
    ).fetchone()

    conn.close()

    if not file:
        return "File not found."

    # Role-based access control
    if session["role"] != "admin":

        if file["owner_id"] != session["user_id"]:
            return "Access denied."

    path = os.path.join(
        UPLOAD_FOLDER,
        file["stored_name"]
    )

    if not os.path.exists(path):
        return "Stored file not found."

    # Read encrypted file
    with open(path, "rb") as f:
        encrypted_data = f.read()

    # Decrypt
    decrypted_data = cipher.decrypt(encrypted_data)

    return send_file(
        io.BytesIO(decrypted_data),
        as_attachment=True,
        download_name=file["filename"]
    )


# -----------------------------
# Temporary download link
# -----------------------------

@app.route("/generate-link/<int:file_id>")
def generate_link(file_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    file = conn.execute(
        "SELECT * FROM files WHERE id = ?",
        (file_id,)
    ).fetchone()

    if not file:
        conn.close()
        return "File not found."

    if session["role"] != "admin":

        if file["owner_id"] != session["user_id"]:
            conn.close()
            return "Access denied."

    token = secrets.token_urlsafe(32)

    # Link valid for 5 minutes
    expires_at = int(time.time()) + 300

    conn.execute(
        """
        UPDATE files
        SET token = ?, expires_at = ?
        WHERE id = ?
        """,
        (token, expires_at, file_id)
    )

    conn.commit()
    conn.close()

    return f"""
    Temporary download link:

    http://127.0.0.1:5000/temp-download/{token}

    This link expires in 5 minutes.
    """


# -----------------------------
# Temporary download
# -----------------------------

@app.route("/temp-download/<token>")
def temp_download(token):

    conn = get_db()

    file = conn.execute(
        """
        SELECT * FROM files
        WHERE token = ?
        """,
        (token,)
    ).fetchone()

    conn.close()

    if not file:
        return "Invalid download link."

    if file["expires_at"] < int(time.time()):
        return "Download link has expired."

    path = os.path.join(
        UPLOAD_FOLDER,
        file["stored_name"]
    )

    with open(path, "rb") as f:
        encrypted_data = f.read()

    decrypted_data = cipher.decrypt(encrypted_data)

    return send_file(
        io.BytesIO(decrypted_data),
        as_attachment=True,
        download_name=file["filename"]
    )


# -----------------------------
# Logout
# -----------------------------

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# -----------------------------
# Start application
# -----------------------------

if __name__ == "__main__":

    init_db()

    app.run(debug=True)