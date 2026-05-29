-- ============================================================
--  SecureCorp Database Backup
--  Generated: 2025-03-01 03:00:00 UTC
--  Server: securecorp-db-01.internal
--  CONFIDENTIAL — Internal use only
-- ============================================================

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT, password TEXT,
    email TEXT, role TEXT, api_key TEXT, created TEXT
);

INSERT INTO users VALUES(1,'admin','admin','admin@securecorp.local','admin','adm-9f3b2c1d4e5a6b7c','2024-01-01');
INSERT INTO users VALUES(2,'alice','alice123','alice@securecorp.local','user','usr-1a2b3c4d5e6f7890','2024-02-10');
INSERT INTO users VALUES(3,'bob','bob123','bob@securecorp.local','user','usr-0987654321abcdef','2024-03-05');
INSERT INTO users VALUES(4,'charlie','charlie123','charlie@securecorp.local','user','usr-fedcba9876543210','2024-04-15');
INSERT INTO users VALUES(5,'devops','devops2024','devops@securecorp.local','admin','dev-a1b2c3d4e5f67890','2024-01-15');

CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT,
    content TEXT, classification TEXT, created TEXT
);

INSERT INTO documents VALUES(1,1,'Plan Estratégico 2025','CONFIDENCIAL: Expansión a 3 mercados. Presupuesto: $4.2M','secret','2025-01-10');
INSERT INTO documents VALUES(2,1,'Credenciales de Infraestructura','DB: 10.0.0.5 user:sa_prod pass:Pr0d_DB_S3cr3t!','secret','2025-01-15');
INSERT INTO documents VALUES(5,5,'Claves CI/CD','GH_TOKEN=ghp_xKj8mN2pQr4sT6uV8wX0yZ2aB4cD6eF8','secret','2025-02-20');

-- Fin del backup
-- Próximo backup programado: 2025-04-01 03:00:00 UTC
