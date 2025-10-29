from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime
import os

app = Flask(__name__)
app.secret_key = "clave_segura_para_sesiones"
DB_PATH = "tareas.db"  # 🔹 nombre de la base de datos

# -------------------- CREAR BASE DE DATOS AUTOMÁTICAMENTE --------------------
def crear_bd():
    if not os.path.exists(DB_PATH):
        con = sqlite3.connect(DB_PATH)
        cur = con.cursor()
        cur.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            completed INTEGER DEFAULT 0,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        ''')
        con.commit()
        con.close()
        print("✅ Base de datos 'base.db' creada exitosamente.")

crear_bd()

# -------------------- CONEXIÓN DB --------------------
def get_db():
    if 'db' not in g:
        con = sqlite3.connect(DB_PATH)
        con.row_factory = sqlite3.Row
        g.db = con
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop('db', None)
    if db is not None:
        db.close()

# -------------------- DECORADOR LOGIN --------------------
def login_required(f):
    @wraps(f)
    def decorado(*args, **kwargs):
        if 'user_id' not in session:
            flash("Debes iniciar sesión para continuar", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorado

# -------------------- RUTAS DE AUTENTICACIÓN --------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        if not username or not password:
            flash("Usuario y contraseña son obligatorios.", "danger")
            return render_template("register.html")

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), datetime.utcnow().isoformat())
            )
            db.commit()
            flash("Registro exitoso. Inicia sesión.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("El nombre de usuario ya existe.", "danger")

    return render_template("register.html")

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash("Bienvenido " + username, "success")
            return redirect(url_for('dashboard'))
        else:
            flash("Usuario o contraseña incorrectos.", "danger")

    return render_template("login.html")

@app.route('/logout')
def logout():
    session.clear()
    flash("Sesión cerrada correctamente.", "info")
    return redirect(url_for('login'))

# -------------------- RUTAS DE TAREAS --------------------
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template("index.html")

@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    tareas = db.execute("SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC",
                        (session['user_id'],)).fetchall()
    return render_template("dashboard.html", tasks=tareas)

@app.route('/tasks/create', methods=['GET', 'POST'])
@login_required
def create_task():
    if request.method == 'POST':
        titulo = request.form['title'].strip()
        descripcion = request.form['description'].strip()

        if not titulo:
            flash("El título es obligatorio.", "danger")
            return render_template("task_form.html", action="Crear")

        db = get_db()
        db.execute(
            "INSERT INTO tasks (title, description, completed, user_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (titulo, descripcion, 0, session['user_id'], datetime.utcnow().isoformat())
        )
        db.commit()
        flash("Tarea creada correctamente.", "success")
        return redirect(url_for('dashboard'))

    return render_template("task_form.html", action="Crear")

@app.route('/tasks/<int:id>/edit', methods=['GET', 'POST'])
@login_required
def edit_task(id):
    db = get_db()
    tarea = db.execute("SELECT * FROM tasks WHERE id = ? AND user_id = ?",
                       (id, session['user_id'])).fetchone()
    if not tarea:
        flash("Tarea no encontrada.", "danger")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        titulo = request.form['title'].strip()
        descripcion = request.form['description'].strip()
        completado = 1 if request.form.get('completed') == 'on' else 0

        db.execute("UPDATE tasks SET title=?, description=?, completed=? WHERE id=? AND user_id=?",
                   (titulo, descripcion, completado, id, session['user_id']))
        db.commit()
        flash("Tarea actualizada.", "success")
        return redirect(url_for('dashboard'))

    return render_template("task_form.html", action="Editar", task=tarea)

@app.route('/tasks/<int:id>/delete', methods=['POST'])
@login_required
def delete_task(id):
    db = get_db()
    db.execute("DELETE FROM tasks WHERE id = ? AND user_id = ?", (id, session['user_id']))
    db.commit()
    flash("Tarea eliminada.", "info")
    return redirect(url_for('dashboard'))

@app.route('/tasks/<int:id>/toggle', methods=['POST'])
@login_required
def toggle_task(id):
    db = get_db()
    tarea = db.execute("SELECT * FROM tasks WHERE id = ? AND user_id = ?",
                       (id, session['user_id'])).fetchone()
    if tarea:
        nuevo_estado = 0 if tarea['completed'] else 1
        db.execute("UPDATE tasks SET completed = ? WHERE id = ? AND user_id = ?",
                   (nuevo_estado, id, session['user_id']))
        db.commit()
        flash("Estado de la tarea actualizado.", "success")
    return redirect(url_for('dashboard'))

# -------------------- MAIN --------------------
if __name__ == "__main__":
    app.run(debug=True)
