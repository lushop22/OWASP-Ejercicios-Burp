"""
Inicializa la base de datos del IDOR Lab con usuarios y datos de prueba.
"""
import sqlite3
import secrets
import os

DATABASE = os.environ.get('DATABASE', os.path.join(os.path.dirname(__file__), 'vulnbank.db'))


def init_db():
    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    cur.executescript('''
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS invoices;
        DROP TABLE IF EXISTS messages;
        DROP TABLE IF EXISTS files;
        DROP TABLE IF EXISTS orders;
    ''')

    cur.execute('''
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT    UNIQUE NOT NULL,
            password TEXT    NOT NULL,
            email    TEXT    NOT NULL,
            full_name TEXT,
            phone    TEXT,
            address  TEXT,
            ssn      TEXT,
            balance  REAL    DEFAULT 0,
            role     TEXT    DEFAULT 'user',
            api_key  TEXT
        )
    ''')

    cur.execute('''
        CREATE TABLE invoices (
            id          INTEGER PRIMARY KEY,
            user_id     INTEGER NOT NULL,
            amount      REAL    NOT NULL,
            description TEXT,
            date        TEXT,
            status      TEXT DEFAULT 'pending',
            card_last4  TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    cur.execute('''
        CREATE TABLE messages (
            id           INTEGER PRIMARY KEY,
            sender_id    INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject      TEXT,
            content      TEXT,
            date         TEXT,
            is_read      INTEGER DEFAULT 0,
            FOREIGN KEY (sender_id)    REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        )
    ''')

    cur.execute('''
        CREATE TABLE files (
            id          INTEGER PRIMARY KEY,
            owner_id    INTEGER NOT NULL,
            filename    TEXT    NOT NULL,
            description TEXT,
            content     TEXT,
            upload_date TEXT,
            size        INTEGER,
            file_type   TEXT,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        )
    ''')

    # ── Usuarios ──────────────────────────────────────────────────────────────
    users = [
        (1, 'admin',   'Admin@2025!',   'admin@vulnbank.local',
         'Administrator',  '+1-555-0100', '100 Admin Way, NY 10001', '000-00-0001',
         999999.99, 'admin',  'sk-adm-' + secrets.token_hex(12)),
        (2, 'alice',   'alice123',      'alice@vulnbank.local',
         'Alice Johnson',   '+1-555-0201', '456 Oak Ave, CA 90210', '123-45-6789',
         12500.00,  'user',   'sk-ali-' + secrets.token_hex(12)),
        (3, 'bob',     'bob123',        'bob@vulnbank.local',
         'Bob Smith',       '+1-555-0302', '789 Pine Rd, TX 77001', '987-65-4321',
         5400.50,   'user',   'sk-bob-' + secrets.token_hex(12)),
        (4, 'charlie', 'charlie123',    'charlie@vulnbank.local',
         'Charlie Brown',   '+1-555-0403', '321 Elm St, FL 33101',  '456-78-9012',
         8750.25,   'user',   'sk-cha-' + secrets.token_hex(12)),
        (5, 'diana',   'diana123',      'diana@vulnbank.local',
         'Diana Prince',    '+1-555-0504', '654 Maple Dr, WA 98101', '789-01-2345',
         23100.00,  'user',   'sk-dia-' + secrets.token_hex(12)),
    ]
    cur.executemany(
        'INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?,?)', users
    )

    # ── Facturas ──────────────────────────────────────────────────────────────
    invoices = [
        (1,  2, 1500.00, 'Suscripción Premium — Enero 2025',        '2025-01-15', 'paid',    '4532'),
        (2,  2,  250.00, 'Comisión transferencia internacional',     '2025-02-01', 'paid',    '4532'),
        (3,  2, 3200.00, 'Depósito fondo de inversión',              '2025-02-15', 'paid',    '4532'),
        (4,  3,  750.00, 'Pago cuota préstamo personal Q1',         '2025-01-20', 'paid',    '5678'),
        (5,  3,  120.00, 'Mantenimiento de cuenta anual',            '2025-02-01', 'paid',    '5678'),
        (6,  4, 4500.00, 'Depósito garantía inmueble — PENDIENTE',   '2025-01-10', 'pending', '9012'),
        (7,  4,  890.00, 'Prima seguro de vida',                     '2025-02-20', 'paid',    '9012'),
        (8,  5,12000.00, 'Transferencia portafolio offshore',         '2025-01-05', 'paid',    '3456'),
        (9,  5,  500.00, 'Honorarios consultoría recibidos',         '2025-03-01', 'pending', '3456'),
        (10, 1,50000.00, '[CONFIDENCIAL] Pago auditoría de seguridad','2025-03-15', 'paid',    '0000'),
    ]
    cur.executemany(
        'INSERT INTO invoices VALUES (?,?,?,?,?,?,?)', invoices
    )

    # ── Mensajes privados ─────────────────────────────────────────────────────
    messages = [
        (1, 1, 2, 'Alerta de seguridad en tu cuenta',
         'Estimada Alice,\n\nHemos detectado actividad inusual. Tu contraseña temporal es: TempPass@2025!\n'
         'Por favor cámbiala inmediatamente. Código de verificación: 847291.\n\nAdmin VulnBank',
         '2025-03-01', 0),

        (2, 2, 3, 'Consulta sobre cuenta conjunta',
         'Hola Bob,\n\nPara tramitar la cuenta conjunta necesito enviarte mis datos:\n'
         'SSN: 123-45-6789\nFecha de nacimiento: 15/03/1990\nNúmero de pasaporte: US-987654321\n\nAlice',
         '2025-03-05', 1),

        (3, 1, 4, 'Beneficios cliente VIP — CONFIDENCIAL',
         'Estimado Charlie,\n\nComo cliente VIP tu PIN de acceso premium es: 8847.\n'
         'Tu cuenta offshore asociada: CH-98765-43210 (UBS Geneva).\n'
         'Saldo disponible: $450,000 USD\n\nAdmin VulnBank',
         '2025-03-10', 0),

        (4, 5, 1, 'Autorización transferencia urgente',
         'Necesito autorizar transferencia de $50,000 a cuenta #7890-1234.\n'
         'Código de autorización personal: AUTH-DIANA-7X9P2\n'
         'Mi contraseña de respaldo: BackupP@ss99!\n\nDiana',
         '2025-03-12', 1),

        (5, 3, 5, 'Información confidencial de mercado',
         'Diana,\n\nEl tip interno que te mencioné: la empresa XYZ anunciará fusión el 1 de abril.\n'
         'Esta información es estrictamente confidencial — no la compartas.\n'
         'Token acceso insider portal: INS-TOKEN-BOB-2025-XR7\n\nBob',
         '2025-03-15', 0),
    ]
    cur.executemany(
        'INSERT INTO messages VALUES (?,?,?,?,?,?,?)', messages
    )

    # ── Archivos ──────────────────────────────────────────────────────────────
    files = [
        (1, 2, 'declaracion_renta_2024.pdf', 'Declaración de renta anual 2024',
         'DECLARACIÓN DE RENTA 2024\nContribuyente: Alice Johnson\nSSN: 123-45-6789\n'
         'Ingresos brutos: $85,000\nImpuesto pagado: $18,500\nDevolución: $2,300\n'
         'Número cuenta bancaria: 1234-5678-9012-4532',
         '2025-02-01', 45678, 'pdf'),

        (2, 2, 'estado_cuenta_feb.pdf', 'Estado de cuenta Febrero 2025',
         'ESTADO DE CUENTA — CONFIDENCIAL\nTitular: Alice Johnson\nCuenta: ****4532\n'
         'Saldo disponible: $12,500.00\nLímite crédito: $25,000\nCVV: 741',
         '2025-03-01', 23456, 'pdf'),

        (3, 3, 'contrato_prestamo.pdf', 'Contrato préstamo personal',
         'CONTRATO PRÉSTAMO PERSONAL\nPrestatario: Bob Smith\nMonto: $25,000\n'
         'Tasa de interés: 8.5% EA\nSSN: 987-65-4321\nGarante: Jane Smith\n'
         'Número contrato: LOAN-2025-0042',
         '2025-01-15', 67890, 'pdf'),

        (4, 4, 'portafolio_inversiones.xlsx', 'Portafolio de inversiones Q1 2025',
         'PORTAFOLIO — ESTRICTAMENTE CONFIDENCIAL\nCliente: Charlie Brown\n'
         'Valor total: $450,000\nAcciones: $200,000 (TSLA, AAPL, AMZN)\n'
         'Bonos: $150,000\nCrypto: $100,000 (BTC wallet: bc1q7cy8...)\n'
         'PIN cuenta bróker: 55821',
         '2025-03-20', 34567, 'xlsx'),

        (5, 5, 'cuentas_offshore.pdf', 'Cuentas internacionales — CONFIDENCIAL',
         'ESTRICTAMENTE CONFIDENCIAL — NO DISTRIBUIR\nTitular: Diana Prince\n'
         'Cuenta Offshore: CH-9876543 (UBS Geneva, Suiza)\nSaldo: $1,250,000 USD\n'
         'Contraseña banca online: Pr!nc3ss2025!\nCódigo SWIFT: UBSWCHZH80A',
         '2025-02-28', 12345, 'pdf'),

        (6, 1, 'backup_credenciales.txt', '[ADMIN] Respaldo de credenciales sistema',
         'RESPALDO ADMIN — ACCESO RESTRINGIDO\nalice:alice123\nbob:bob123\n'
         'charlie:charlie123\ndiana:diana123\nadmin:Admin@2025!\n'
         'DB_PASSWORD=vulnbank_db_pass_2025\nJWT_SECRET=super-secret-lab-key-insecure-on-purpose',
         '2025-01-01', 890, 'txt'),
    ]
    cur.executemany(
        'INSERT INTO files VALUES (?,?,?,?,?,?,?,?)', files
    )

    conn.commit()
    conn.close()

    print("=" * 60)
    print("  Base de datos inicializada correctamente")
    print("=" * 60)
    print("\nUsuarios disponibles:")
    print("  alice   / alice123    (user,  ID=2)")
    print("  bob     / bob123      (user,  ID=3)")
    print("  charlie / charlie123  (user,  ID=4)")
    print("  diana   / diana123    (user,  ID=5)")
    print("  admin   / Admin@2025! (admin, ID=1)")
    print()


if __name__ == '__main__':
    init_db()
