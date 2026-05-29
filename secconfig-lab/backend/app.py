"""
SecureCorp — Security Misconfiguration Lab
OWASP A02:2025 — Security Misconfiguration
ADVERTENCIA: Intencionalmente vulnerable. Solo para laboratorios.
"""
import os, sys, sqlite3, datetime, traceback, json, base64
from functools import wraps
import jwt
from flask import Flask, jsonify, request, send_from_directory, make_response, Response
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

# ── Config ────────────────────────────────────────────────────────────────────
HOST       = os.environ.get('HOST', '0.0.0.0')
PORT       = int(os.environ.get('PORT', 5001))
SECRET_KEY = os.environ.get('SECRET_KEY', 'weak-jwt-secret-lab')
DATABASE   = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'securecorp.db'))

# Secretos "de infraestructura" — expuestos a través del endpoint de debug
INFRA_CONFIG = {
    'DATABASE_PASSWORD':    os.environ.get('DATABASE_PASSWORD', 'securecorp_db_P@ss2025!'),
    'SMTP_HOST':            'smtp.securecorp.local',
    'SMTP_PASSWORD':        os.environ.get('SMTP_PASSWORD', 'smtp_mail_P@ss_XYZ'),
    'AWS_ACCESS_KEY_ID':    os.environ.get('AWS_ACCESS_KEY_ID', 'AKIAIOSFODNN7EXAMPLE'),
    'AWS_SECRET_ACCESS_KEY': os.environ.get('AWS_SECRET_ACCESS_KEY', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'),
    'INTERNAL_API_TOKEN':   os.environ.get('INTERNAL_API_TOKEN', 'internal-api-token-abc123xyz789'),
    'JWT_SECRET':           SECRET_KEY,
    'DB_PATH':              DATABASE,
}

# ── Flask ─────────────────────────────────────────────────────────────────────
# MISCONFIGURED: CORS permite cualquier origen con credenciales
app = Flask(__name__, static_folder='static', static_url_path='')
CORS(app, supports_credentials=True, origins='*')


# ── Helpers ───────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def add_security_misconfig_headers(response):
    """
    MISCONFIGURED: Agrega cabeceras que delatan información y OMITE cabeceras de seguridad.
    Un servidor bien configurado agregaría: Strict-Transport-Security, Content-Security-Policy,
    X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
    """
    # Cabeceras que filtran información del servidor
    response.headers['Server']           = 'Flask/3.0.3 Python/3.12 Werkzeug/3.1.8'
    response.headers['X-Powered-By']     = 'SecureCorp-API v2.4.1'
    response.headers['X-Debug-Build']    = 'true'
    response.headers['X-Environment']    = 'production'
    response.headers['X-Internal-Host']  = 'securecorp-api-01.internal:5001'

    # CORS misconfiguration: refleja el Origin exacto del request (permite cualquier origen)
    origin = request.headers.get('Origin')
    if origin:
        response.headers['Access-Control-Allow-Origin']      = origin   # ← reflejado, no '*'
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Access-Control-Allow-Methods']     = 'GET, POST, PUT, DELETE, TRACE, OPTIONS'
        response.headers['Access-Control-Allow-Headers']     = 'Content-Type, Authorization, X-Requested-With'

    # Ausencia total de cabeceras de seguridad (ninguna de las siguientes está presente):
    # Strict-Transport-Security, Content-Security-Policy, X-Frame-Options,
    # X-Content-Type-Options, Referrer-Policy, Permissions-Policy
    return response


app.after_request(add_security_misconfig_headers)


# ── Error handler verbose (EJ1) ───────────────────────────────────────────────
@app.errorhandler(500)
def verbose_error(e):
    """MISCONFIGURED: Devuelve stack trace completo al cliente en producción."""
    return jsonify({
        'error':        str(e),
        'type':         type(e).__name__,
        'traceback':    traceback.format_exc(),
        'python':       sys.version,
        'flask':        '3.0.3',
        'werkzeug':     '3.1.8',
        'database':     DATABASE,
        'server':       'securecorp-api-01.internal',
        'environment':  'production',
    }), 500


# ── Auth helpers ──────────────────────────────────────────────────────────────

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
        if not token:
            return jsonify({'error': 'Token requerido'}), 401
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            request.uid   = payload['user_id']
            request.uname = payload['username']
            request.role  = payload.get('role', 'user')
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expirado'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Token inválido'}), 401
        return f(*args, **kwargs)
    return decorated


def _decode_jwt_vulnerable(token):
    """
    MISCONFIGURED (EJ5): Acepta el algoritmo declarado en el header del propio token.
    Si alg=none, acepta cualquier payload sin verificar la firma.
    """
    try:
        parts = token.split('.')
        if len(parts) < 2:
            return None
        pad = lambda s: s + '=' * (-len(s) % 4)
        header  = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
        payload = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
        alg = header.get('alg', 'HS256')
        if alg.lower() in ('none', ''):
            # VULNERABLE: acepta sin firma
            return payload
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except Exception:
        return None


def require_admin_vulnerable(f):
    """Decorator que usa el decoder vulnerable (EJ5)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
        if not token:
            return jsonify({'error': 'Token requerido'}), 401
        payload = _decode_jwt_vulnerable(token)
        if not payload:
            return jsonify({'error': 'Token inválido'}), 401
        if payload.get('role') != 'admin':
            return jsonify({'error': 'Se requiere rol admin'}), 403
        request.uid   = payload.get('user_id')
        request.role  = payload.get('role')
        return f(*args, **kwargs)
    return decorated


# ═════════════════════════════════════════════════════════════════════════════
# AUTH
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE username=? AND password=?',
        (data.get('username', ''), data.get('password', ''))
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
    return jsonify({'token': token, 'user_id': user['id'],
                    'username': user['username'], 'role': user['role']})


@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    conn = get_db()
    u = conn.execute('SELECT id,username,email,role FROM users WHERE id=?', (request.uid,)).fetchone()
    conn.close()
    return jsonify(dict(u)) if u else (jsonify({'error': 'No encontrado'}), 404)


# ═════════════════════════════════════════════════════════════════════════════
# EJERCICIO 1 — Debug Mode y Stack Traces
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/debug', methods=['GET'])
def debug_endpoint():
    """
    MISCONFIGURED: Endpoint de debug olvidado en producción.
    Expone configuración completa, variables de entorno y secretos.
    """
    import platform
    return jsonify({
        'status':        'debug_mode_active',
        'server':        'securecorp-api-01.internal',
        'environment':   'production',
        'python_version': sys.version,
        'platform':      platform.platform(),
        'database_path': DATABASE,
        'config':        INFRA_CONFIG,
        'env_vars':      {k: v for k, v in os.environ.items()},
        'endpoints': [
            '/api/debug', '/api/_health', '/api/users/search',
            '/api/admin/users', '/api/admin/logs', '/api/admin/panel',
            '/backup/db_backup.sql', '/.env.backup', '/robots.txt',
            '/api/v1/docs'
        ],
        'internal_users': ['admin/admin', 'devops/devops2024'],
    })


@app.route('/api/_health', methods=['GET'])
def health():
    """MISCONFIGURED: Health check con demasiada información interna."""
    return jsonify({
        'status':        'ok',
        'db_connected':  True,
        'db_path':       DATABASE,
        'db_size_bytes': os.path.getsize(DATABASE) if os.path.exists(DATABASE) else 0,
        'jwt_secret':    SECRET_KEY,
        'version':       '2.4.1-dev',
        'build':         'debug',
        'uptime':        'running',
    })


@app.route('/api/users/search', methods=['GET'])
@require_auth
def search_users():
    """
    MISCONFIGURED: En caso de error SQL devuelve el traceback completo
    con la query, el path de la DB y la estructura interna.
    Prueba con q=' para provocar el error.
    """
    q = request.args.get('q', '')
    conn = get_db()
    try:
        # Concatenación directa — provoca error con q="'"
        rows = conn.execute(
            f"SELECT id, username, email, role FROM users WHERE username LIKE '%{q}%'"
        ).fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        conn.close()
        return jsonify({
            'error':      str(e),
            'traceback':  traceback.format_exc(),
            'query':      f"SELECT id, username, email, role FROM users WHERE username LIKE '%{q}%'",
            'database':   DATABASE,
            'hint':       'SQL syntax error — check query parameters',
        }), 500


# ═════════════════════════════════════════════════════════════════════════════
# EJERCICIO 2 — Archivos Sensibles Expuestos
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/robots.txt')
def robots():
    """robots.txt que revela rutas internas."""
    content = """User-agent: *
Disallow: /admin
Disallow: /api/admin
Disallow: /backup
Disallow: /api/debug
Disallow: /api/_health
Disallow: /api/v1/docs
Disallow: /.env.backup
Disallow: /config
Disallow: /api/internal
# Nota interna: recordar eliminar /backup antes del go-live — DevOps Team
"""
    return Response(content, mimetype='text/plain')


@app.route('/.env.backup')
def env_backup():
    """MISCONFIGURED: Backup del .env accesible públicamente."""
    content = """# SecureCorp Production Environment — BACKUP 2025-03-01
# CONFIDENTIAL — DO NOT SHARE

HOST=0.0.0.0
PORT=5001
DOMAIN=securecorp.local
SECRET_KEY=weak-jwt-secret-lab
DATABASE=securecorp.db
DATABASE_PASSWORD=securecorp_db_P@ss2025!
SMTP_HOST=smtp.securecorp.local
SMTP_PORT=587
SMTP_USER=noreply@securecorp.local
SMTP_PASSWORD=smtp_mail_P@ss_XYZ
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_REGION=us-east-1
S3_BUCKET=securecorp-prod-files
INTERNAL_API_TOKEN=internal-api-token-abc123xyz789
ADMIN_DEFAULT_PASS=admin
REDIS_URL=redis://:R3d!s_P@ss@10.0.0.8:6379/0
STRIPE_SECRET_KEY=sk_live_EXAMPLE_KEY_PLACEHOLDER
"""
    return Response(content, mimetype='text/plain')


@app.route('/backup/<path:filename>')
def backup_files(filename):
    """MISCONFIGURED: Directorio de backups accesible sin autenticación."""
    backup_dir = os.path.join(app.static_folder, 'backup')
    filepath = os.path.join(backup_dir, filename)
    if os.path.exists(filepath):
        return send_from_directory(backup_dir, filename, mimetype='text/plain')
    return jsonify({'error': 'Archivo no encontrado'}), 404


@app.route('/api/v1/docs', methods=['GET'])
def api_docs():
    """MISCONFIGURED: Swagger/OpenAPI expuesto sin autenticación."""
    return jsonify({
        'openapi': '3.0.0',
        'info':    {'title': 'SecureCorp Internal API', 'version': '2.4.1'},
        'servers': [{'url': 'http://securecorp.local:5001'}],
        'paths': {
            '/api/auth/login':              {'post': {'summary': 'Login — default: admin/admin'}},
            '/api/debug':                   {'get':  {'summary': '[DEV] Debug info — NO AUTH REQUIRED'}},
            '/api/_health':                 {'get':  {'summary': '[DEV] Health check con JWT secret'}},
            '/api/users/search':            {'get':  {'summary': 'Buscar usuarios (vulnerable a SQL injection)'}},
            '/api/admin/users':             {'get':  {'summary': 'Listar todos los usuarios [ADMIN]'}},
            '/api/admin/logs':              {'get':  {'summary': 'Ver audit logs [ADMIN]'}},
            '/api/admin/panel':             {'get':  {'summary': 'Panel admin — valida JWT con alg:none aceptado'}},
            '/api/admin/documents/secret':  {'get':  {'summary': 'Documentos clasificados [ADMIN — alg:none bypass]'}},
            '/.env.backup':                 {'get':  {'summary': 'Backup de variables de entorno [PÚBLICO]'}},
            '/backup/db_backup.sql':        {'get':  {'summary': 'Dump de base de datos [PÚBLICO]'}},
        },
        'note': 'Este documento NO debería ser público. Mover detrás de autenticación.'
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJERCICIO 3 — CORS Wildcard + Security Headers
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/profile', methods=['GET', 'OPTIONS'])
@require_auth
def get_profile():
    """
    MISCONFIGURED: CORS refleja cualquier Origin con credentials=true.
    Las cabeceras de seguridad están ausentes (ver add_security_misconfig_headers).
    """
    conn = get_db()
    u = conn.execute('SELECT id,username,email,role,api_key FROM users WHERE id=?', (request.uid,)).fetchone()
    conn.close()
    return jsonify(dict(u))


@app.route('/api/headers/check', methods=['GET'])
def headers_check():
    """Devuelve análisis de las cabeceras de seguridad de la respuesta actual."""
    missing = [
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'X-Frame-Options',
        'X-Content-Type-Options',
        'Referrer-Policy',
        'Permissions-Policy',
    ]
    return jsonify({
        'present_but_dangerous': {
            'Server':        'Flask/3.0.3 Python/3.12 Werkzeug/3.1.8  ← revela stack tecnológico',
            'X-Powered-By':  'SecureCorp-API v2.4.1  ← revela versión interna',
            'X-Debug-Build': 'true  ← confirma build de debug en producción',
        },
        'missing_security_headers': missing,
        'cors_config': {
            'issue':       'Origin reflejado con Access-Control-Allow-Credentials: true',
            'impact':      'Cualquier origen puede hacer peticiones credenciadas a esta API',
            'example':     'Origin: https://attacker.com → ACAO: https://attacker.com + ACAC: true',
        },
    })


@app.route('/api/cors/token', methods=['GET'])
@require_auth
def cors_token_leak():
    """
    Endpoint que devuelve el token del usuario autenticado.
    Con CORS mal configurado, un sitio atacante puede llamar a este endpoint
    desde el navegador de la víctima y robar el token.
    """
    token = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
    conn  = get_db()
    u     = conn.execute('SELECT id,username,role FROM users WHERE id=?', (request.uid,)).fetchone()
    conn.close()
    return jsonify({
        'message':     'Este endpoint devuelve tu JWT si lo llamas con credenciales',
        'your_token':  token,
        'user':        dict(u),
        'vuln_note':   'Con CORS misconfigured, attacker.com puede obtener este token llamándolo desde el navegador de la víctima',
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJERCICIO 4 — HTTP Methods & Default Credentials
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/trace', methods=['GET', 'POST', 'PUT', 'DELETE', 'TRACE', 'OPTIONS', 'PATCH'])
def trace_endpoint():
    """
    MISCONFIGURED: Método TRACE habilitado.
    Refleja todos los headers de la petición incluyendo Authorization y Cookie.
    Esto facilita ataques Cross-Site Tracing (XST).
    """
    if request.method == 'TRACE':
        # Reconstruir el mensaje HTTP completo para reflejarlo
        req_line = f"{request.method} {request.full_path} HTTP/1.1\r\n"
        headers  = ''.join(f"{k}: {v}\r\n" for k, v in request.headers)
        body     = req_line + headers
        resp = make_response(body)
        resp.headers['Content-Type'] = 'message/http'
        return resp
    return jsonify({'methods_allowed': ['GET', 'POST', 'PUT', 'DELETE', 'TRACE', 'OPTIONS', 'PATCH'],
                    'note': 'TRACE habilitado — envía TRACE a este endpoint para ver reflejados tus headers'})


@app.route('/api/admin/login', methods=['POST'])
def admin_login():
    """
    MISCONFIGURED: Panel admin con credenciales por defecto (admin/admin).
    Nunca se cambiaron las credenciales predeterminadas al desplegar.
    """
    data = request.get_json() or {}
    if data.get('username') == 'admin' and data.get('password') == 'admin':
        token = jwt.encode({
            'user_id':  1,
            'username': 'admin',
            'role':     'admin',
            'source':   'admin_panel',
            'exp':      datetime.datetime.utcnow() + datetime.timedelta(hours=24)
        }, SECRET_KEY, algorithm='HS256')
        return jsonify({
            'token':    token,
            'message':  'Bienvenido al panel de administración',
            'role':     'admin',
            'warning':  'Estás usando las credenciales por defecto. Cámbialas.',
        })
    return jsonify({'error': 'Credenciales inválidas', 'hint': 'Prueba admin/admin'}), 401


@app.route('/api/admin/users', methods=['GET'])
@require_auth
def admin_users():
    """Accesible con cualquier token admin (incluyendo el del panel con creds por defecto)."""
    if request.role != 'admin':
        return jsonify({'error': 'Acceso denegado'}), 403
    conn = get_db()
    users = conn.execute('SELECT id,username,password,email,role,api_key,created FROM users').fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


@app.route('/api/admin/logs', methods=['GET'])
@require_auth
def admin_logs():
    if request.role != 'admin':
        return jsonify({'error': 'Acceso denegado'}), 403
    conn  = get_db()
    logs  = conn.execute('SELECT * FROM audit_logs ORDER BY timestamp DESC').fetchall()
    conn.close()
    return jsonify([dict(l) for l in logs])


@app.route('/api/http/methods', methods=['GET'])
def http_methods():
    """Informa qué métodos HTTP están activos en el servidor."""
    return jsonify({
        'enabled_methods': ['GET', 'POST', 'PUT', 'DELETE', 'TRACE', 'OPTIONS', 'PATCH', 'HEAD'],
        'dangerous':       ['TRACE → Cross-Site Tracing (XST)', 'PUT → subida arbitraria de archivos'],
        'test_url':        '/api/trace',
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJERCICIO 5 — JWT alg:none Algorithm Confusion
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/admin/panel', methods=['GET'])
@require_admin_vulnerable
def admin_panel():
    """
    MISCONFIGURED: Valida JWT con decoder vulnerable que acepta alg:none.
    Un atacante puede forjar un token con role=admin sin conocer el SECRET_KEY.
    """
    conn  = get_db()
    users = conn.execute('SELECT id,username,email,role FROM users').fetchall()
    docs  = conn.execute("SELECT * FROM documents WHERE classification='secret'").fetchall()
    tokens = conn.execute('SELECT * FROM api_tokens').fetchall()
    conn.close()
    return jsonify({
        'message':       'Acceso al panel de administración',
        'alg_note':      'Este endpoint acepta alg:none — cualquiera puede forjar un token admin',
        'users':         [dict(u) for u in users],
        'secret_docs':   [dict(d) for d in docs],
        'api_tokens':    [dict(t) for t in tokens],
        'infra_config':  INFRA_CONFIG,
    })


@app.route('/api/admin/documents/secret', methods=['GET'])
@require_admin_vulnerable
def secret_documents():
    """Endpoint de documentos secretos — protegido con el decoder vulnerable."""
    conn = get_db()
    docs = conn.execute("SELECT * FROM documents WHERE classification='secret'").fetchall()
    conn.close()
    return jsonify({
        'message':    'Documentos clasificados — nivel SECRET',
        'documents':  [dict(d) for d in docs],
        'alg_bypass': 'Accedido mediante JWT alg:none bypass',
    })


@app.route('/api/jwt/info', methods=['GET'])
@require_auth
def jwt_info():
    """Devuelve información del token actual para el ejercicio 5."""
    token   = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
    parts   = token.split('.')
    pad     = lambda s: s + '=' * (-len(s) % 4)
    try:
        header  = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
        payload = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
    except Exception:
        header = payload = {}
    return jsonify({
        'raw_token':    token,
        'header':       header,
        'payload':      payload,
        'parts':        {'header': parts[0], 'payload': parts[1], 'signature': parts[2] if len(parts) > 2 else ''},
        'attack_hint':  'Cambia alg a "none", role a "admin", elimina la firma y accede a /api/admin/panel',
    })


# ═════════════════════════════════════════════════════════════════════════════
# General / endpoints auxiliares
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/users', methods=['GET'])
@require_auth
def list_users():
    conn = get_db()
    rows = conn.execute('SELECT id, username, role FROM users ORDER BY id').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/documents', methods=['GET'])
@require_auth
def list_documents():
    conn = get_db()
    rows = conn.execute(
        "SELECT id,title,classification,created FROM documents WHERE owner_id=? OR classification='public'",
        (request.uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ═════════════════════════════════════════════════════════════════════════════
# Servir frontend estático
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.static_folder, 'index.html')


# ═════════════════════════════════════════════════════════════════════════════
# Arranque
# ═════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        from init_db import init_db
        init_db()
    print(f"\n  SecureCorp SecConfig Lab → http://{HOST}:{PORT}")
    print(f"  Dominio local: http://securecorp.local:{PORT}\n")
    app.run(host=HOST, port=PORT, debug=True)
