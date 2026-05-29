"""
Inicializa la base de datos del SecConfig Lab.
"""
import sqlite3, secrets, os

DATABASE = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'securecorp.db'))


def init_db():
    conn = sqlite3.connect(DATABASE)
    cur  = conn.cursor()

    cur.executescript('''
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS documents;
        DROP TABLE IF EXISTS audit_logs;
        DROP TABLE IF EXISTS api_tokens;
    ''')

    cur.execute('''
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email    TEXT NOT NULL,
            role     TEXT DEFAULT 'user',
            api_key  TEXT,
            created  TEXT
        )
    ''')

    cur.execute('''
        CREATE TABLE documents (
            id             INTEGER PRIMARY KEY,
            owner_id       INTEGER NOT NULL,
            title          TEXT NOT NULL,
            content        TEXT,
            classification TEXT DEFAULT 'public',
            created        TEXT,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    ''')

    cur.execute('''
        CREATE TABLE audit_logs (
            id        INTEGER PRIMARY KEY,
            user_id   INTEGER,
            action    TEXT,
            detail    TEXT,
            ip        TEXT,
            timestamp TEXT
        )
    ''')

    cur.execute('''
        CREATE TABLE api_tokens (
            id         INTEGER PRIMARY KEY,
            user_id    INTEGER NOT NULL,
            token      TEXT NOT NULL,
            scope      TEXT,
            created    TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    # ── Usuarios ──────────────────────────────────────────────
    users = [
        (1, 'admin',   'admin',       'admin@securecorp.local',   'admin', 'adm-' + secrets.token_hex(12), '2024-01-01'),
        (2, 'alice',   'alice123',    'alice@securecorp.local',   'user',  'usr-' + secrets.token_hex(12), '2024-02-10'),
        (3, 'bob',     'bob123',      'bob@securecorp.local',     'user',  'usr-' + secrets.token_hex(12), '2024-03-05'),
        (4, 'charlie', 'charlie123',  'charlie@securecorp.local', 'user',  'usr-' + secrets.token_hex(12), '2024-04-15'),
        (5, 'devops',  'devops2024',  'devops@securecorp.local',  'admin', 'dev-' + secrets.token_hex(12), '2024-01-15'),
    ]
    cur.executemany('INSERT INTO users VALUES (?,?,?,?,?,?,?)', users)

    # ── Documentos ────────────────────────────────────────────
    documents = [
        (1, 1, 'Plan Estratégico 2025', 'CONFIDENCIAL: Expansión a 3 mercados nuevos. Presupuesto: $4.2M. CEO firma requerida.', 'secret', '2025-01-10'),
        (2, 1, 'Credenciales de Infraestructura', 'Servidor DB: 10.0.0.5:5432\nUser: sa_prod\nPass: Pr0d_DB_S3cr3t!\nRedis: redis://10.0.0.8:6379?auth=R3d!s_P@ss', 'secret', '2025-01-15'),
        (3, 2, 'Informe Q1 2025', 'Resultados del primer trimestre. Crecimiento del 18%.', 'confidential', '2025-03-31'),
        (4, 3, 'Manual de onboarding', 'Guía para nuevos empleados de SecureCorp.', 'public', '2024-12-01'),
        (5, 5, 'Claves de Despliegue CI/CD', 'GitHub Actions secret: GH_TOKEN=ghp_xKj8mN2pQr4sT6uV8wX0yZ2aB4cD6eF8\nDockerHub: dockerhub_user / D0ck3rH@b_P@ss\nK8s API: https://k8s.securecorp.local:6443\nK8s Token: eyJhbGci...REDACTED', 'secret', '2025-02-20'),
    ]
    cur.executemany('INSERT INTO documents VALUES (?,?,?,?,?,?)', documents)

    # ── Audit logs ─────────────────────────────────────────────
    logs = [
        (1, 1, 'LOGIN',        'Inicio de sesión exitoso', '10.0.0.1', '2025-03-01 08:00:00'),
        (2, 2, 'VIEW_DOC',     'Accedió a documento ID=3', '10.0.0.2', '2025-03-01 09:15:00'),
        (3, 1, 'ADMIN_ACTION', 'Cambió contraseña de charlie', '10.0.0.1', '2025-03-02 10:30:00'),
        (4, 5, 'DEPLOY',       'Desplegó versión 2.4.1 a producción', '10.0.0.5', '2025-03-10 14:00:00'),
        (5, 3, 'FAILED_LOGIN', 'Intento fallido — contraseña incorrecta', '192.168.1.100', '2025-03-12 22:47:00'),
    ]
    cur.executemany('INSERT INTO audit_logs VALUES (?,?,?,?,?,?)', logs)

    # ── API Tokens ────────────────────────────────────────────
    tokens = [
        (1, 1, 'adm-token-' + secrets.token_hex(8), 'admin:full', '2025-01-01'),
        (2, 2, 'usr-token-' + secrets.token_hex(8), 'read:write', '2025-02-01'),
        (3, 5, 'dev-token-' + secrets.token_hex(8), 'deploy:full', '2025-02-15'),
    ]
    cur.executemany('INSERT INTO api_tokens VALUES (?,?,?,?,?)', tokens)

    conn.commit()
    conn.close()

    print("=" * 60)
    print("  SecConfig Lab — Base de datos inicializada")
    print("=" * 60)
    print("\nUsuarios:")
    print("  alice   / alice123   (user,  ID=2)")
    print("  bob     / bob123     (user,  ID=3)")
    print("  charlie / charlie123 (user,  ID=4)")
    print("  admin   / admin      (admin, ID=1)  ← credenciales por defecto!")
    print("  devops  / devops2024 (admin, ID=5)")
    print()


if __name__ == '__main__':
    init_db()
