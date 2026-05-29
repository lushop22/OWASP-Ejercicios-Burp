"""
CryptoVault — Cryptographic Failures Lab
OWASP A04:2025 — Cryptographic Failures
ADVERTENCIA: Intencionalmente vulnerable. Solo para laboratorios.

Ejercicios:
  EJ1 - MD5 sin salt   → crack con rainbow tables
  EJ2 - Base64 "cifrado" → no es cifrado, solo encoding
  EJ3 - AES-ECB        → cut-and-paste attack (bloques idénticos)
  EJ4 - JWT secreto débil → brute-force "secret"
  EJ5 - AES-CBC bit flip  → voltear bit en IV para cambiar plaintext
"""
import os, sys, sqlite3, datetime, hashlib, base64, json
from functools import wraps
import jwt
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from flask import Flask, jsonify, request, send_from_directory, Response
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

# ── Config ────────────────────────────────────────────────────────────────────
HOST       = os.environ.get('HOST', '0.0.0.0')
PORT       = int(os.environ.get('PORT', 5002))
SECRET_KEY = os.environ.get('SECRET_KEY', 'secret')   # EJ4: deliberadamente débil
DATABASE   = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'cryptovault.db'))

# EJ3 — Clave AES hardcodeada (falla criptográfica: clave predecible y fija)
ECB_KEY = bytes.fromhex('000102030405060708090a0b0c0d0e0f')

# EJ5 — Clave AES hardcodeada para CBC
CBC_KEY = bytes.fromhex('deadbeefcafebabedeadbeefcafebabe')

app = Flask(__name__, static_folder='static', static_url_path='')
CORS(app, supports_credentials=True)


# ── DB ────────────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# ── Helpers criptográficos ────────────────────────────────────────────────────

def md5(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

def sha1(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()

# EJ2: Base64 como "cifrado"
def b64_encode_token(data: dict) -> str:
    return base64.b64encode(json.dumps(data).encode()).decode()

def b64_decode_token(token: str) -> dict:
    return json.loads(base64.b64decode(token.encode()))

# EJ3: AES-ECB ticket
def ecb_encrypt_block(plaintext_16: bytes) -> bytes:
    return AES.new(ECB_KEY, AES.MODE_ECB).encrypt(plaintext_16)

def ecb_make_ticket(username: str, access_level: int) -> str:
    """
    Ticket = 2 bloques ECB de 16 bytes cada uno (32 hex chars cada uno = 64 total):
      Bloque 0: 'access_level=X  ' (14 chars + 2 espacios = 16 bytes)
      Bloque 1: 'username=XXXXXXX' (9 + username padded to 16 bytes)
    """
    blk0 = f"access_level={access_level}  ".encode('latin-1')[:16].ljust(16)
    blk1 = f"username={username}".encode('latin-1')[:16].ljust(16)
    return (ecb_encrypt_block(bytes(blk0)) + ecb_encrypt_block(bytes(blk1))).hex()

def ecb_read_ticket(hex_ticket: str) -> dict:
    data    = bytes.fromhex(hex_ticket)
    cipher  = AES.new(ECB_KEY, AES.MODE_ECB)
    plain   = cipher.decrypt(data[:16]) + cipher.decrypt(data[16:32])
    blk0    = plain[:16].decode('latin-1').strip()
    blk1    = plain[16:32].decode('latin-1').strip()
    access  = int(blk0.split('=')[1])
    user    = blk1.split('=')[1]
    return {'access_level': access, 'username': user}

# EJ5: AES-CBC token  formato: hex(IV[16] + ciphertext)
# Plaintext: "access=0&username=alice&role=user"
#   Byte 7 = '0' (en bloque 0)
#   Para cambiarlo: IV[7] ^= ord('0') ^ ord('1') = 0x01
def cbc_make_token(username: str, access: int = 0) -> str:
    plaintext = f"access={access}&username={username}&role=user"
    iv        = get_random_bytes(16)
    cipher    = AES.new(CBC_KEY, AES.MODE_CBC, iv)
    ct        = cipher.encrypt(pad(plaintext.encode(), 16))
    return (iv + ct).hex()

def cbc_read_token(hex_token: str) -> dict:
    raw  = bytes.fromhex(hex_token)
    iv   = raw[:16]
    ct   = raw[16:]
    try:
        plain = unpad(AES.new(CBC_KEY, AES.MODE_CBC, iv).decrypt(ct), 16).decode('latin-1')
    except ValueError:
        raise ValueError('padding_error')
    params = {}
    for part in plain.split('&'):
        if '=' in part:
            k, v = part.split('=', 1)
            params[k.strip()] = v.strip()
    return params


# ── Auth ──────────────────────────────────────────────────────────────────────

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
        if not token:
            return jsonify({'error': 'Token requerido'}), 401
        try:
            # EJ4: SECRET_KEY = "secret" — crackeable con hashcat
            payload       = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            request.uid   = payload['user_id']
            request.uname = payload['username']
            request.role  = payload.get('role', 'user')
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expirado'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Token inválido'}), 401
        return f(*args, **kwargs)
    return decorated


# ═════════════════════════════════════════════════════════════════════════════
# AUTH — login retorna los 4 tokens vulnerables de una vez
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/auth/login', methods=['POST'])
def login():
    data     = request.get_json() or {}
    username = data.get('username', '')
    password = data.get('password', '')

    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    conn.close()

    if not user or md5(password) != user['password_hash']:
        return jsonify({'error': 'Credenciales inválidas'}), 401

    # EJ4: JWT con secreto débil "secret"
    jwt_token = jwt.encode({
        'user_id':  user['id'],
        'username': user['username'],
        'role':     user['role'],
        'exp':      datetime.datetime.utcnow() + datetime.timedelta(hours=8)
    }, SECRET_KEY, algorithm='HS256')

    # EJ2: "token seguro" = base64 puro (sin HMAC, sin cifrado real)
    b64_token = b64_encode_token({
        'user_id':     user['id'],
        'username':    user['username'],
        'role':        user['role'],
        'email':       user['email'],
        'ssn':         user['ssn'],
        'credit_card': user['credit_card'],
    })

    # EJ3: ticket AES-ECB con access_level=0
    ecb_ticket = ecb_make_ticket(user['username'], 0)

    # EJ5: token AES-CBC con access=0
    cbc_token = cbc_make_token(user['username'], 0)

    return jsonify({
        'token':        jwt_token,   # EJ4
        'secure_token': b64_token,   # EJ2
        'ecb_ticket':   ecb_ticket,  # EJ3
        'cbc_token':    cbc_token,   # EJ5
        'user_id':      user['id'],
        'username':     user['username'],
        'role':         user['role'],
    })


@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    conn = get_db()
    u    = conn.execute('SELECT id,username,email,role FROM users WHERE id=?', (request.uid,)).fetchone()
    conn.close()
    return jsonify(dict(u)) if u else (jsonify({'error': 'No encontrado'}), 404)


# ═════════════════════════════════════════════════════════════════════════════
# EJ1 — MD5 sin salt
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/debug/hashes', methods=['GET'])
def debug_hashes():
    """
    VULNERABLE: endpoint de debug que expone los hashes MD5 de todos los usuarios.
    MD5 sin salt → vulnerable a rainbow tables y fuerza bruta offline.
    """
    conn  = get_db()
    users = conn.execute('SELECT id,username,email,password_hash,hash_algo FROM users').fetchall()
    conn.close()
    return jsonify({
        'warning':    'Endpoint de debug activo en producción',
        'hash_type':  'MD5 sin salt — vulnerable a rainbow tables',
        'users':      [dict(u) for u in users],
        'crack_urls': ['https://crackstation.net', 'https://md5decrypt.net'],
        'hashcat_cmd': 'hashcat -a 0 -m 0 hashes.txt rockyou.txt',
    })


@app.route('/api/hash/demo', methods=['POST'])
def hash_demo():
    """Demuestra la diferencia entre MD5 sin salt y un hash con salt adecuado."""
    data     = request.get_json() or {}
    password = data.get('password', 'test')
    return jsonify({
        'password':          password,
        'md5_nosalt':        md5(password),
        'sha1_nosalt':       sha1(password),
        'sha256_nosalt':     hashlib.sha256(password.encode()).hexdigest(),
        'md5_samepass_diff': [md5(password), md5(password)],   # siempre iguales → rainbow table
        'note':              'Sin salt, dos usuarios con la misma contraseña tienen el mismo hash',
        'recommendation':    'Usar bcrypt/argon2 con salt aleatorio por usuario',
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJ2 — Base64 como "cifrado"
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/token/verify', methods=['GET'])
def token_verify():
    """
    VULNERABLE: acepta el base64 token sin HMAC.
    El cliente puede modificar el JSON (cambiar role a admin), re-encodificar
    en base64 y obtener acceso elevado.
    """
    token = request.headers.get('X-Secure-Token', '')
    if not token:
        return jsonify({'error': 'Header X-Secure-Token requerido'}), 401
    try:
        data = b64_decode_token(token)
    except Exception:
        return jsonify({'error': 'Token malformado'}), 400

    # SIN verificación de integridad → el cliente puede alterar el payload
    role = data.get('role', 'user')
    resp = {'message': 'Token aceptado', 'decoded_data': data, 'your_role': role}
    if role == 'admin':
        conn  = get_db()
        vault = conn.execute('SELECT * FROM vault_entries').fetchall()
        conn.close()
        resp['admin_vault'] = [dict(v) for v in vault]
        resp['admin_note']  = 'Acceso admin concedido por modificación del token base64'
    return jsonify(resp)


@app.route('/api/token/info', methods=['GET'])
@require_auth
def token_info():
    """Devuelve el secure_token del usuario actual para el ejercicio 2."""
    conn = get_db()
    u    = conn.execute('SELECT * FROM users WHERE id=?', (request.uid,)).fetchone()
    conn.close()
    u    = dict(u)
    token = b64_encode_token({
        'user_id': u['id'], 'username': u['username'], 'role': u['role'],
        'email': u['email'], 'ssn': u['ssn'], 'credit_card': u['credit_card'],
    })
    return jsonify({
        'secure_token':  token,
        'decoded':       b64_decode_token(token),
        'encoding':      'base64 puro (no es cifrado — es codificación reversible sin clave)',
        'attack_hint':   'Decodifica, cambia "role":"user" → "role":"admin", re-encodifica',
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJ3 — AES-ECB cut-and-paste
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/ecb/ticket', methods=['GET'])
@require_auth
def ecb_ticket():
    """Devuelve el ticket ECB del usuario autenticado (access_level=0)."""
    ticket = ecb_make_ticket(request.uname, 0)
    return jsonify({
        'ticket':    ticket,
        'structure': {
            'bloque_0_hex': ticket[:32],
            'bloque_1_hex': ticket[32:],
            'bloque_0_plain': f'access_level=0  ',
            'bloque_1_plain': f'username={request.uname}'.ljust(16)[:16],
        },
        'note': 'AES-ECB: cada bloque de 16 bytes se cifra independientemente con la misma clave',
    })


@app.route('/api/ecb/oracle', methods=['POST'])
def ecb_oracle():
    """
    VULNERABLE: oracle de cifrado ECB — usa la misma clave que el sistema de tickets.
    Permite cifrar bloques de 16 bytes arbitrarios con ECB_KEY.
    Con esto, el atacante puede cifrar 'access_level=1  ' y obtener el bloque
    que luego puede insertar como bloque 0 de su ticket.
    """
    data  = request.get_json() or {}
    plain = data.get('data', '')
    plain_bytes = plain.encode('latin-1')
    if len(plain_bytes) != 16:
        return jsonify({'error': f'Se requieren exactamente 16 bytes. Recibido: {len(plain_bytes)}'}), 400
    encrypted = ecb_encrypt_block(plain_bytes)
    return jsonify({
        'plaintext':       plain,
        'plaintext_hex':   plain_bytes.hex(),
        'ciphertext_hex':  encrypted.hex(),
        'key_note':        'Usa el mismo ECB_KEY que el sistema de tickets',
    })


@app.route('/api/ecb/vault', methods=['GET'])
def ecb_vault():
    """
    Accede al vault si el ticket tiene access_level=1.
    Con AES-ECB, el atacante puede forjar un ticket válido con access_level=1
    sin conocer la clave: usa el oracle para obtener el bloque cifrado
    de 'access_level=1  ' y lo sustituye como bloque 0 de su ticket.
    """
    ticket = request.args.get('ticket', '')
    if not ticket:
        return jsonify({'error': 'Parámetro ticket requerido'}), 400
    try:
        parsed = ecb_read_ticket(ticket)
    except Exception as e:
        return jsonify({'error': f'Ticket inválido: {e}'}), 400

    if parsed['access_level'] != 1:
        return jsonify({
            'error':        'Acceso denegado',
            'access_level': parsed['access_level'],
            'username':     parsed['username'],
        }), 403

    conn   = get_db()
    vault  = conn.execute('SELECT * FROM vault_entries').fetchall()
    conn.close()
    return jsonify({
        'message':  'ECB Vault desbloqueado',
        'username': parsed['username'],
        'vault':    [dict(v) for v in vault],
        'attack':   'cut-and-paste exitoso: bloque 0 reemplazado mediante ECB oracle',
    })


@app.route('/api/ecb/demo', methods=['POST'])
def ecb_demo():
    """Demuestra el patrón ECB: mismos bloques de entrada → mismos bloques de salida."""
    data  = request.get_json() or {}
    plain = data.get('data', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
    plain_bytes = plain.encode('latin-1')
    padded = pad(plain_bytes, 16)
    cipher = AES.new(ECB_KEY, AES.MODE_ECB)
    ct     = cipher.encrypt(padded)
    blocks_in  = [padded[i:i+16].hex() for i in range(0, len(padded), 16)]
    blocks_out = [ct[i:i+16].hex()     for i in range(0, len(ct),     16)]
    repeats = len(blocks_out) != len(set(blocks_out))
    return jsonify({
        'plaintext':         plain,
        'ciphertext_hex':    ct.hex(),
        'input_blocks':      blocks_in,
        'output_blocks':     blocks_out,
        'identical_blocks':  repeats,
        'vuln_note':         'Bloques de entrada idénticos → bloques de salida idénticos (ninguna difusión entre bloques)',
    })


# ═════════════════════════════════════════════════════════════════════════════
# EJ4 — JWT con secreto débil
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/jwt/info', methods=['GET'])
@require_auth
def jwt_info():
    """Devuelve el token actual decodificado para iniciar el ejercicio 4."""
    token  = request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
    parts  = token.split('.')
    pad_b64 = lambda s: s + '=' * (-len(s) % 4)
    try:
        header  = json.loads(base64.urlsafe_b64decode(pad_b64(parts[0])))
        payload = json.loads(base64.urlsafe_b64decode(pad_b64(parts[1])))
    except Exception:
        header = payload = {}
    return jsonify({
        'raw_token': token,
        'header':    header,
        'payload':   payload,
        'parts':     {'header': parts[0], 'payload': parts[1], 'signature': parts[2] if len(parts) > 2 else ''},
        'attack':    'Fuerza bruta del secreto HMAC-SHA256: hashcat -a 0 -m 16500 token.jwt rockyou.txt',
        'secret_hint': 'El secreto está en el top 10 de contraseñas más comunes',
    })


@app.route('/api/vault/admin', methods=['GET'])
@require_auth
def vault_admin():
    """Endpoint reservado para admins — protegido solo por el JWT débil."""
    if request.role != 'admin':
        return jsonify({'error': 'Se requiere rol admin', 'your_role': request.role}), 403
    conn  = get_db()
    vault = conn.execute('SELECT * FROM vault_entries').fetchall()
    users = conn.execute('SELECT id,username,password_hash,role FROM users').fetchall()
    conn.close()
    return jsonify({
        'message':    'Admin vault desbloqueado mediante JWT con secreto crackeado',
        'secret_used': SECRET_KEY,
        'vault':      [dict(v) for v in vault],
        'users':      [dict(u) for u in users],
    })


@app.route('/api/jwt/bruteforce_sim', methods=['POST'])
def jwt_bruteforce_sim():
    """
    Simula fuerza bruta del secreto JWT con una lista corta de candidatos.
    En un ataque real se usaría hashcat o jwt_tool con rockyou.txt.
    """
    data  = request.get_json() or {}
    token = data.get('token', '')
    wordlist = [
        'secret','password','123456','admin','token','key','jwt','pass',
        'qwerty','letmein','abc123','changeme','default','master','root',
        'secure','private','test','demo','dev','prod','api',
    ]
    found = None
    for word in wordlist:
        try:
            jwt.decode(token, word, algorithms=['HS256'])
            found = word
            break
        except Exception:
            continue
    if found:
        payload = jwt.decode(token, found, algorithms=['HS256'],
                             options={'verify_exp': False})
        return jsonify({
            'cracked': True,
            'secret':  found,
            'payload': payload,
            'next_step': f'Forja un nuevo JWT con role=admin y secret="{found}"',
        })
    return jsonify({'cracked': False, 'tried': len(wordlist),
                    'hint': 'Usa hashcat con rockyou.txt para una lista más completa'})


# ═════════════════════════════════════════════════════════════════════════════
# EJ5 — AES-CBC bit flip
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/cbc/token', methods=['GET'])
@require_auth
def cbc_token_endpoint():
    """Devuelve el token CBC del usuario actual (access=0)."""
    token = cbc_make_token(request.uname, 0)
    raw   = bytes.fromhex(token)
    iv_hex = raw[:16].hex()
    ct_hex = raw[16:].hex()
    return jsonify({
        'token':          token,
        'format':         'hex(IV[16bytes] + ciphertext)',
        'iv_hex':         iv_hex,
        'ciphertext_hex': ct_hex,
        'plaintext_hint': f'access=0&username={request.uname}&role=user',
        'attack_hint': {
            'target_byte':    'Byte 7 del token (IV[7]) protege el carácter "0" en "access=0"',
            'position':       'access=0 → "0" está en posición 7 del plaintext → bloque 0 → protegido por IV[7]',
            'xor_amount':     "ord('0') XOR ord('1') = 0x30 XOR 0x31 = 0x01",
            'operation':      'token[14:16] (IV[7] en hex) → nuevo valor = int(token[14:16],16) XOR 0x01',
            'token_positions': 'Hex: IV=chars[0:32], IV[7]=chars[14:16]',
        },
    })


@app.route('/api/cbc/resource', methods=['GET'])
def cbc_resource():
    """
    EJ5: Devuelve recurso clasificado si el token CBC muestra access=1.
    Retorna errores distintos para padding error vs acceso denegado
    (información filtrada que facilita el ataque).
    """
    token = request.args.get('token', '')
    if not token:
        return jsonify({'error': 'Parámetro token requerido'}), 400
    try:
        params = cbc_read_token(token)
    except ValueError as e:
        if 'padding_error' in str(e):
            return jsonify({
                'error': 'Error de padding PKCS7 — bytes finales del ciphertext inválidos',
                'type':  'padding_error',
                'hint':  'El bit flip afectó los bloques de padding. Prueba modificar solo IV[7].',
            }), 400
        return jsonify({'error': str(e)}), 400
    except Exception:
        return jsonify({'error': 'Token malformado — no es hexadecimal válido'}), 400

    access = params.get('access', '0').strip()
    if access != '1':
        return jsonify({
            'error':        'Acceso denegado',
            'access_value': access,
            'username':     params.get('username', '?'),
            'tip':          'El token muestra access=0. Voltea IV[7] con XOR 0x01.',
        }), 403

    conn  = get_db()
    vault = conn.execute('SELECT * FROM vault_entries').fetchall()
    conn.close()
    return jsonify({
        'message':          'Recurso clasificado desbloqueado via CBC bit flip',
        'username':         params.get('username', '?'),
        'role':             params.get('role', '?'),
        'access':           access,
        'classified_vault': [dict(v) for v in vault],
        'attack_success':   'CBC bit flip: IV[7] ^= 0x01 → "access=0" → "access=1"',
    })


# ═════════════════════════════════════════════════════════════════════════════
# General
# ═════════════════════════════════════════════════════════════════════════════

@app.route('/api/users', methods=['GET'])
@require_auth
def list_users():
    conn = get_db()
    rows = conn.execute('SELECT id,username,role FROM users ORDER BY id').fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/api/documents', methods=['GET'])
@require_auth
def list_documents():
    conn = get_db()
    rows = conn.execute(
        'SELECT id,title FROM documents WHERE owner_id=?', (request.uid,)
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve(path):
    if path and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.static_folder, 'index.html')


if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        from init_db import init_db
        init_db()
    print(f"\n  CryptoVault Lab → http://{HOST}:{PORT}")
    print(f"  Dominio: http://cryptovault.local:{PORT}\n")
    app.run(host=HOST, port=PORT, debug=True)
