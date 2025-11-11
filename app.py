import os, sqlite3
from flask import Flask, render_template, request, redirect, session, url_for, abort
from flask_bcrypt import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-secret")
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per hour"])

DB_PATH = "meow.db"
FLAG = os.getenv("FLAG", "")
HOST = os.getenv("HOST", "127.0.0.1")
PORT = int(os.getenv("PORT", "5000"))
ADMIN_INIT_PASSWORD = os.getenv("ADMIN_INIT_PASSWORD", "")
BUYER_INIT_PASSWORD = os.getenv("BUYER_INIT_PASSWORD", "")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, role TEXT CHECK(role IN ('pembeli','admin')) NOT NULL DEFAULT 'pembeli');"
    )
    c.execute("SELECT COUNT(*) FROM users WHERE id=1")
    if c.fetchone()[0] == 0:
        admin_pw = ADMIN_INIT_PASSWORD or os.urandom(16).hex()
        c.execute("INSERT INTO users (id, username, password, role) VALUES (1, ?, ?, 'admin')", ("admin", generate_password_hash(admin_pw).decode(),))
    c.execute("SELECT COUNT(*) FROM users WHERE id=101")
    if c.fetchone()[0] == 0:
        buyer_pw = BUYER_INIT_PASSWORD or os.urandom(12).hex()
        c.execute("INSERT INTO users (id, username, password, role) VALUES (101, ?, ?, 'pembeli')", ("meowhop", generate_password_hash(buyer_pw).decode(),))
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] < 102:
        for i in range(2, 101):
            try:
                c.execute("INSERT OR IGNORE INTO users (id, username, password, role) VALUES (?, ?, '', 'pembeli')", (i, f"user{i}",))
            except Exception:
                pass
    conn.commit()
    conn.close()

@app.before_request
def ensure_db():
    init_db()

def current_user():
    if 'user_id' in session:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT id, username, role FROM users WHERE id = ?", (session['user_id'],))
        row = c.fetchone()
        conn.close()
        return row
    return None

def login_required(view):
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped

def admin_required(view):
    def wrapped(*args, **kwargs):
        u = current_user()
        if not u or u['role'] != 'admin':
            abort(403)
        return view(*args, **kwargs)
    wrapped.__name__ = view.__name__
    return wrapped

@app.route('/login', methods=['GET','POST'])
@limiter.limit("10 per minute")
def login():
    if request.method == 'POST':
        username = request.form.get('username','').strip()
        password = request.form.get('password','')
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT id, username, password, role FROM users WHERE username = ?", (username,))
        row = c.fetchone()
        conn.close()
        if row and (row['password'] and check_password_hash(row['password'], password)):
            session['user_id'] = row['id']
            session['username'] = row['username']
            session['role'] = row['role']
            return redirect('/dashboard')
        return render_template('login.html', error="Username atau password salah.")
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

@app.route('/dashboard')
def dashboard():
    if not current_user():
        return redirect('/login')
    return render_template('dashboard.html')

@app.route('/profile', methods=['GET','POST'])
def profile():
    if not current_user():
        return redirect('/login')
    conn = get_db()
    c = conn.cursor()
    if request.method == 'POST' and request.form.get('action') == 'update_username':
        new_username = request.form.get('new_username','').strip()
        if new_username:
            c.execute("UPDATE users SET username=? WHERE id=?", (new_username, session['user_id']))
            conn.commit()
            session['username'] = new_username
            from flask import url_for
            return redirect(url_for('profile', id=session['user_id']))
    user_id_from_url = request.args.get('id')
    if user_id_from_url:
        c.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id_from_url,))
        data = c.fetchone()
        if data:
            session['user_id'] = data['id']
            session['username'] = data['username']
            session['role'] = data['role']
    c.execute("SELECT id, username, role FROM users WHERE id = ?", (session['user_id'],))
    data = c.fetchone()
    conn.close()
    return render_template('profile.html', user=data, msg=None)

@app.route('/admin')
def admin():
    u = current_user()
    if not u or u['role'] != 'admin':
        abort(403)
    return render_template('admin.html', flag=FLAG)

@app.route('/orders')
def orders():
    if not current_user():
        return redirect('/login')
    return render_template('orders.html')

@app.route('/cart')
def cart():
    if not current_user():
        return redirect('/login')
    return render_template('cart.html')

@app.route('/wishlist')
def wishlist():
    if not current_user():
        return redirect('/login')
    return render_template('wishlist.html')

@app.route('/support')
def support():
    if not current_user():
        return redirect('/login')
    return render_template('support.html')

if __name__ == '__main__':
    app.run(host=HOST, port=PORT)
