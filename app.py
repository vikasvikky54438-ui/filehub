from flask import Flask, render_template, request, redirect, session, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "CHANGE_THIS_TO_A_RANDOM_SECRET_KEY"

# =========================
# ADMIN SETTINGS
# =========================

ADMIN_USERNAME = "vikas"
ADMIN_PASSWORD = "654321"

DATABASE = "database.db"

# =========================
# DATABASE
# =========================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        category TEXT,
        download_link TEXT,
        downloads INTEGER DEFAULT 0,
        created_by TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS comments(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER,
        username TEXT,
        comment TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()

# =========================
# HOME
# =========================

@app.route("/")
def home():

    search = request.args.get("search", "")
    category = request.args.get("category", "")

    conn = get_db()
    cur = conn.cursor()

    query = "SELECT * FROM files WHERE 1=1"
    params = []

    if search:
        query += " AND title LIKE ?"
        params.append("%" + search + "%")

    if category:
        query += " AND category = ?"
        params.append(category)

    query += " ORDER BY id DESC"

    cur.execute(query, params)

    files = cur.fetchall()

    cur.execute(
        "SELECT DISTINCT category FROM files WHERE category IS NOT NULL AND category != ''"
    )

    categories = cur.fetchall()

    conn.close()

    return render_template(
        "index.html",
        files=files,
        search=search,
        category=category,
        categories=categories
    )
# =========================
# REGISTER
# =========================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        hashed_password = generate_password_hash(password)

        conn = get_db()
        cur = conn.cursor()

        try:
            cur.execute(
                "INSERT INTO users(username,password) VALUES(?,?)",
                (username, hashed_password)
            )

            conn.commit()

            flash("Account created successfully")
            return redirect("/login")

        except:
            flash("Username already exists")

        finally:
            conn.close()

    return render_template("register.html")

# =========================
# USER LOGIN
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cur.fetchone()

        conn.close()

        if user and check_password_hash(
            user["password"],
            password
        ):
            session["user"] = username

            flash("Logged in successfully")

            return redirect("/")

        flash("Invalid username or password")

    return render_template("login.html")

# =========================
# LOGOUT
# =========================

@app.route("/logout")
def logout():

    session.clear()

    flash("Logged out")

    return redirect("/")

# =========================
# ADMIN LOGIN
# =========================

@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        if (
            username == ADMIN_USERNAME and
            password == ADMIN_PASSWORD
        ):
            session["admin"] = True

            flash("Admin logged in")

            return redirect("/admin")

        flash("Wrong admin credentials")

    return render_template("login.html")

# =========================
# ADMIN PANEL
# =========================

@app.route("/admin", methods=["GET", "POST"])
def admin():

    if not session.get("admin"):
        return redirect("/admin-login")

    if request.method == "POST":

        title = request.form["title"]
        description = request.form["description"]
        category = request.form["category"]
        download_link = request.form["download_link"]

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            """
            INSERT INTO files
            (title, description, category, download_link, created_by)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                title,
                description,
                category,
                download_link,
                ADMIN_USERNAME
            )
        )

        conn.commit()
        conn.close()

        flash("File added successfully!")

        return redirect("/admin")

    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM files ORDER BY id DESC")
    files = cur.fetchall()

    conn.close()

    return render_template(
        "admin.html",
        files=files
    )

# =========================
# START SERVER
# =========================
@app.route("/download/<int:file_id>")
def download_file(file_id):

    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM files WHERE id=?",
        (file_id,)
    )

    file = cur.fetchone()

    if not file:
        conn.close()
        return "File not found"

    cur.execute(
        """
        UPDATE files
        SET downloads = downloads + 1
        WHERE id=?
        """,
        (file_id,)
    )

    conn.commit()
    conn.close()

    return redirect(file["download_link"])
@app.route("/delete/<int:file_id>")
def delete_file(file_id):

    if not session.get("admin"):
        return redirect("/admin-login")

    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "DELETE FROM files WHERE id=?",
        (file_id,)
    )

    conn.commit()
    conn.close()

    flash("File deleted successfully!")

    return redirect("/admin")
@app.route("/edit/<int:file_id>", methods=["GET", "POST"])
def edit_file(file_id):

    if not session.get("admin"):
        return redirect("/admin-login")

    conn = get_db()
    cur = conn.cursor()

    if request.method == "POST":

        title = request.form["title"]
        description = request.form["description"]
        category = request.form["category"]
        download_link = request.form["download_link"]

        cur.execute(
            """
            UPDATE files
            SET title=?,
                description=?,
                category=?,
                download_link=?
            WHERE id=?
            """,
            (
                title,
                description,
                category,
                download_link,
                file_id
            )
        )

        conn.commit()
        conn.close()

        flash("File updated successfully!")

        return redirect("/admin")

    cur.execute(
        "SELECT * FROM files WHERE id=?",
        (file_id,)
    )

    file = cur.fetchone()

    conn.close()

    return render_template(
        "file.html",
        file=file
    )
if __name__ == "__main__":
    app.run(debug=True)