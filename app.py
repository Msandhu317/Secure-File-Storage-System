from flask import Flask, render_template, request, redirect, session, send_file
import sqlite3, os
from werkzeug.security import generate_password_hash, check_password_hash
from encryption import encrypt, decrypt

app = Flask(__name__)
app.secret_key = "securekey"

UPLOAD_FOLDER = "uploads/encrypted"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def db_conn():
    return sqlite3.connect("database.db")

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form["username"]
        pwd = request.form["password"]

        db = db_conn()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (user,))
        data = cur.fetchone()

        if data and check_password_hash(data[2], pwd):
            session["user"] = user
            return redirect("/dashboard")

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        user = request.form["username"]
        pwd = generate_password_hash(request.form["password"])

        db = db_conn()
        cur = db.cursor()
        cur.execute("INSERT INTO users VALUES(NULL, ?, ?)", (user, pwd))
        db.commit()
        return redirect("/")

    return render_template("register.html")

@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "user" not in session:
        return redirect("/")

    if request.method == "POST":
        file = request.files["file"]
        encrypted = encrypt(file.read())

        path = os.path.join(UPLOAD_FOLDER, file.filename)
        with open(path, "wb") as f:
            f.write(encrypted)

    files = os.listdir(UPLOAD_FOLDER)
    return render_template("dashboard.html", files=files)

@app.route("/download/<filename>")
def download(filename):
    path = os.path.join(UPLOAD_FOLDER, filename)

    with open(path, "rb") as f:
        decrypted = decrypt(f.read())

    temp = "temp_" + filename
    with open(temp, "wb") as f:
        f.write(decrypted)

    return send_file(temp, as_attachment=True)

app.run(debug=True)
