"""
VulnBank — IDOR Lab
Laboratorio de práctica OWASP A01:2025 - Broken Access Control (IDOR)
ADVERTENCIA: Esta aplicación es INTENCIONALMENTE VULNERABLE. Solo para uso en entornos de lab.
"""
import os
import sqlite3
import datetime
from functools import wraps

import jwt
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

# ── Configuración ─────────────────────────────────────────────────────────────
HOST       = os.environ.get('HOST', '0.0.0.0')
PORT       = int(os.environ.get('PORT', 5000))
SECRET_KEY = os.environ.get('SECRET_KEY', 'super-secret-lab-key-insecure-on-purpose')
DATABASE   = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'vulnbank.db'))

app = Flask(__name__, static_folder='static', static_url_path='')
CORS(app, supports_credentials=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def require_auth(f):
    """Verifica que el token JWT sea válido — NO verifica autorización sobre recursos."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get('Authorization', '')
        token = auth.removeprefix('Bearer ').strip() if auth.startswith('Bearer ') else None
        if not token:
            return jsonify({'error': 'Token requerido'}), 401
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            request.uid  = payload['user_id']
            request.uname = payload['username']
            request.role  = payload.get('role', 'user')
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expirado'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Token inválido'}), 401
        return f(*args, **kwargs)
    return decorated


# ── Auth ──────────────────────────────────────────────────────────────────────

@app.route('/api/auth/login', methods=['POST'])
def login():
    data     = request.get_json() or {}
    username = data.get('username', '')
    password = data.get('password', '')

    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE username=? AND password=?', (username, password)
    ).fetchone()
    conn.close()

    if not user:
        return jsonify({'error': 'Credenciales inválidas'}), 401

    token = jwt.encode({
        'user_id':  user['id'],
        'username': user['username'],
        'role':     user['role'],
        'exp':      datetime.datetime.utcnow() + datetime.timedelta(hours=8)
    }, SECRET_KEY, algorithm='HS256')

    return jsonify({
        'token':    token,
        'user_id':  user['id'],
        'username': user['username'],
        'role':     user['role']
    })


@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    conn = get_db()
    user = conn.execute(
        'SELECT id, username, email, role, balance FROM users WHERE id=?', (request.uid,)
    ).fetchone()
    conn.close()
    return jsonify(dict(user)) if user else (jsonify({'error': 'No encontrado'}), 404)


# ── EJERCICIO 1 — Perfil de usuario (IDOR lectura básica) ─────────────────────
# VULNERABILIDAD: retorna datos sensibles de CUALQUIER user_id sin verificar
# que el token pertenezca a ese usuario.
# FIX que debería existir: if user_id != request.uid: return 403

@app.route('/api/users/<int:user_id>/profile', methods=['GET'])
@require_auth
def get_profile(user_id):
    conn = get_db()
    user = conn.execute(
        'SELECT id, username, email, full_name, phone, address, ssn, balance, role '
        'FROM users WHERE id=?', (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'Usuario no encontrado'}), 404
    # [IDOR] Sin verificación de propiedad
    return jsonify(dict(user))


# ── EJERCICIO 2 — Facturas (IDOR con IDs secuenciales) ───────────────────────
# VULNERABILIDAD: Las facturas tienen IDs secuenciales y no se verifica
# que invoice.user_id == token.user_id.

@app.route('/api/invoices', methods=['GET'])
@require_auth
def list_invoices():
    """Endpoint correcto: lista solo las facturas del usuario autenticado."""
    conn = get_db()
    rows = conn.execute(
        'SELECT id, amount, description, date, status FROM invoices WHERE user_id=?',
        (request.uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/invoices/<int:invoice_id>', methods=['GET'])
@require_auth
def get_invoice(invoice_id):
    conn = get_db()
    inv = conn.execute('SELECT * FROM invoices WHERE id=?', (invoice_id,)).fetchone()
    conn.close()
    if not inv:
        return jsonify({'error': 'Factura no encontrada'}), 404
    # [IDOR] Sin: if inv['user_id'] != request.uid: return 403
    return jsonify(dict(inv))


# ── EJERCICIO 3 — Mensajes privados (IDOR en inbox) ──────────────────────────
# VULNERABILIDAD: Cualquier usuario autenticado puede leer el contenido
# de cualquier mensaje conociendo su ID.

@app.route('/api/messages', methods=['GET'])
@require_auth
def list_messages():
    """Endpoint correcto: solo mensajes recibidos por el usuario autenticado."""
    conn = get_db()
    rows = conn.execute(
        '''SELECT m.id, m.subject, m.date, m.is_read, u.username AS sender
           FROM messages m JOIN users u ON m.sender_id=u.id
           WHERE m.recipient_id=? ORDER BY m.date DESC''',
        (request.uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/messages/<int:msg_id>', methods=['GET'])
@require_auth
def get_message(msg_id):
    conn = get_db()
    msg = conn.execute('SELECT * FROM messages WHERE id=?', (msg_id,)).fetchone()
    conn.close()
    if not msg:
        return jsonify({'error': 'Mensaje no encontrado'}), 404
    # [IDOR] Sin: if msg['recipient_id'] != request.uid and msg['sender_id'] != request.uid: return 403
    return jsonify(dict(msg))


# ── EJERCICIO 4 — Archivos / Documentos (IDOR en descarga) ───────────────────
# VULNERABILIDAD: El contenido completo del archivo (incluyendo datos sensibles)
# se devuelve sin verificar que el owner_id coincida con el usuario del token.

@app.route('/api/files', methods=['GET'])
@require_auth
def list_files():
    """Endpoint correcto: solo archivos del usuario autenticado."""
    conn = get_db()
    rows = conn.execute(
        'SELECT id, filename, description, upload_date, size, file_type '
        'FROM files WHERE owner_id=?', (request.uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/files/<int:file_id>', methods=['GET'])
@require_auth
def get_file(file_id):
    conn = get_db()
    f = conn.execute('SELECT * FROM files WHERE id=?', (file_id,)).fetchone()
    conn.close()
    if not f:
        return jsonify({'error': 'Archivo no encontrado'}), 404
    # [IDOR] Sin: if f['owner_id'] != request.uid: return 403
    return jsonify(dict(f))


# ── EJERCICIO 5 — Configuración de cuenta (IDOR escritura + API Key) ─────────
# VULNERABILIDAD DOBLE:
#   a) GET  /api/account/{user_id}/apikey  — lee la API key de cualquier usuario
#   b) PUT  /api/account/{user_id}/email   — modifica el email de cualquier usuario
#      (account takeover por escritura IDOR)

@app.route('/api/account/<int:user_id>/apikey', methods=['GET'])
@require_auth
def get_apikey(user_id):
    conn = get_db()
    user = conn.execute(
        'SELECT id, username, api_key FROM users WHERE id=?', (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'Usuario no encontrado'}), 404
    # [IDOR] Sin: if user_id != request.uid: return 403
    return jsonify({'user_id': user['id'], 'username': user['username'], 'api_key': user['api_key']})


@app.route('/api/account/<int:user_id>/email', methods=['PUT'])
@require_auth
def update_email(user_id):
    data      = request.get_json() or {}
    new_email = data.get('email', '').strip()
    if not new_email:
        return jsonify({'error': 'El campo email es requerido'}), 400

    conn = get_db()
    user = conn.execute('SELECT id, username FROM users WHERE id=?', (user_id,)).fetchone()
    if not user:
        conn.close()
        return jsonify({'error': 'Usuario no encontrado'}), 404

    # [IDOR] Sin: if user_id != request.uid: return 403
    conn.execute('UPDATE users SET email=? WHERE id=?', (new_email, user_id))
    conn.commit()
    conn.close()

    return jsonify({
        'message':   f'Email actualizado exitosamente para {user["username"]}',
        'user_id':   user_id,
        'new_email': new_email
    })


@app.route('/api/account/<int:user_id>/settings', methods=['GET'])
@require_auth
def get_settings(user_id):
    """Devuelve configuración completa (incluye email actual, visible para cualquier user_id)."""
    conn = get_db()
    user = conn.execute(
        'SELECT id, username, email, phone, address FROM users WHERE id=?', (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        return jsonify({'error': 'Usuario no encontrado'}), 404
    # [IDOR] Sin verificación de propiedad
    return jsonify(dict(user))


# ── Listado de usuarios (para referencia en lab) ──────────────────────────────

@app.route('/api/users', methods=['GET'])
@require_auth
def list_users():
    """Devuelve lista básica de usuarios (ID y username) para orientar las pruebas."""
    conn = get_db()
    rows = conn.execute('SELECT id, username, role FROM users ORDER BY id').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ── Servir frontend ───────────────────────────────────────────────────────────

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.static_folder, 'index.html')


# ── Arranque ──────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        from init_db import init_db
        init_db()
    print(f"\n  VulnBank IDOR Lab corriendo en http://{HOST}:{PORT}")
    print(f"  Para dominio local agrega a /etc/hosts:")
    print(f"    127.0.0.1  vulnbank.local\n")
    app.run(host=HOST, port=PORT, debug=True)
