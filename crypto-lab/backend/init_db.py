"""
Inicializa la base de datos del CryptoVault Lab.
Contraseñas almacenadas como MD5 sin salt (EJ1).
"""
import sqlite3, hashlib, os

DATABASE = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'cryptovault.db'))

md5 = lambda p: hashlib.md5(p.encode()).hexdigest()

def init_db():
    conn = sqlite3.connect(DATABASE)
    cur  = conn.cursor()

    cur.executescript('''
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS documents;
        DROP TABLE IF EXISTS vault_entries;
    ''')

    cur.execute('''
        CREATE TABLE users (
            id          INTEGER PRIMARY KEY,
            username    TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            hash_algo   TEXT DEFAULT 'md5',
            email       TEXT NOT NULL,
            role        TEXT DEFAULT 'user',
            ssn         TEXT,
            credit_card TEXT
        )
    ''')

    cur.execute('''
        CREATE TABLE documents (
            id       INTEGER PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            title    TEXT,
            content  TEXT,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    ''')

    cur.execute('''
        CREATE TABLE vault_entries (
            id      INTEGER PRIMARY KEY,
            key     TEXT NOT NULL,
            value   TEXT NOT NULL,
            level   TEXT DEFAULT 'secret'
        )
    ''')

    # Passwords: admin, alice123, password, 12345, qwerty
    users = [
        (1,'admin',   md5('admin'),    'md5','admin@cryptovault.local',  'admin','000-00-0001','4111-1111-1111-1111'),
        (2,'alice',   md5('alice123'), 'md5','alice@cryptovault.local',  'user', '123-45-6789','4532-1234-5678-9012'),
        (3,'bob',     md5('password'), 'md5','bob@cryptovault.local',    'user', '987-65-4321','5425-2334-3010-9903'),
        (4,'charlie', md5('12345'),    'md5','charlie@cryptovault.local','user', '456-78-9012','3714-4963-5398-431'),
        (5,'diana',   md5('qwerty'),   'md5','diana@cryptovault.local',  'user', '789-01-2345','6011-1111-1111-1117'),
    ]
    cur.executemany('INSERT INTO users VALUES (?,?,?,?,?,?,?,?)', users)

    documents = [
        (1,1,'Plan de continuidad de negocio','Clasificado: Servidores de backup en 10.0.1.0/24'),
        (2,2,'Notas personales','Mi contraseña del banco: M1C0ntr4s3ña!'),
        (3,3,'Claves de cifrado deprecadas','DES-56: uso interno hasta 2020. RC4 eliminado por vulnerabilidades.'),
        (4,1,'Inventario de claves','AES-128 ECB (DEPRECADO), RSA-512 (OBSOLETO), MD5 passwords (INSEGURO)'),
    ]
    cur.executemany('INSERT INTO documents VALUES (?,?,?,?)', documents)

    vault_entries = [
        (1,'VAULT_MASTER_KEY',    'VLT-MASTER-XK29-CLASSIFIED-2025','top_secret'),
        (2,'SERVER_BACKUP_KEY',   'BAK-7f3a9c2b-1d4e-6f8a-prod',    'secret'),
        (3,'PROD_DB_PASSWORD',    'Pr0d_DB_S3cr3t_2025!',            'secret'),
        (4,'AWS_ROOT_KEY',        'AKIA-ROOT-EXAMPLE-VAULT-KEY',     'top_secret'),
        (5,'CIPHER_SUITE_CONFIG', 'TLS_RSA_WITH_RC4_128_MD5 (WEAK)', 'internal'),
    ]
    cur.executemany('INSERT INTO vault_entries VALUES (?,?,?,?)', vault_entries)

    conn.commit()
    conn.close()

    print("=" * 60)
    print("  CryptoVault Lab — Base de datos inicializada")
    print("=" * 60)
    print("\nUsuarios (contraseñas como MD5 sin salt):")
    print("  alice   / alice123  (MD5: e0fba38268d0ec66ef1cb452d5885e53)")
    print("  bob     / password  (MD5: 5f4dcc3b5aa765d61d8327deb882cf99)")
    print("  charlie / 12345     (MD5: 827ccb0eea8a706c4c34a16891f84e7b)")
    print("  diana   / qwerty    (MD5: d8578edf8458ce06fbc5bb76a58c5ca4)")
    print("  admin   / admin     (MD5: 21232f297a57a5a743894a0e4a801fc3)")
    print()

if __name__ == '__main__':
    init_db()
