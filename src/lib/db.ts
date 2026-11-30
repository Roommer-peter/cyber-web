import bcrypt from 'bcryptjs';
import path from 'node:path';
import sqlite3 from 'sqlite3';

export type UserRole = 'admin' | 'user';
export type AuditStatus = 'SUCCESS' | 'FAILED';
export type SqlValue = string | number | null;

export interface User {
  id: number;
  username: string;
  email: string;
  password_hash: string;
  role: UserRole;
  is_active: number;
  created_at: string;
  updated_at: string;
}

interface LegacyUser {
  id: number;
  username: string | null;
  password: string | null;
  role: string | null;
}

interface MigratedUser {
  id: number;
  username: string;
  email: string;
  passwordHash: string;
  role: UserRole;
}

interface TableColumn {
  name: string;
}

interface RunResult {
  lastID: number;
  changes: number;
}

const globalForDb = globalThis as typeof globalThis & {
  __accountDb?: sqlite3.Database;
  __accountDbReady?: Promise<void>;
};

function openDb(): sqlite3.Database {
  if (!globalForDb.__accountDb) {
    globalForDb.__accountDb = new sqlite3.Database(
      path.join(process.cwd(), 'lab.db'),
      sqlite3.OPEN_READWRITE | sqlite3.OPEN_CREATE
    );
  }
  return globalForDb.__accountDb;
}

function run(db: sqlite3.Database, sql: string, values: SqlValue[] = []): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    db.run(sql, values, function (error) {
      if (error) reject(error);
      else resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function get<T>(db: sqlite3.Database, sql: string, values: SqlValue[] = []): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    db.get(sql, values, (error, row) => {
      if (error) reject(error);
      else resolve(row as T | undefined);
    });
  });
}

function all<T>(db: sqlite3.Database, sql: string, values: SqlValue[] = []): Promise<T[]> {
  return new Promise((resolve, reject) => {
    db.all(sql, values, (error, rows) => {
      if (error) reject(error);
      else resolve(rows as T[]);
    });
  });
}

const usersTable = `
  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )
`;

async function migrateUsers(db: sqlite3.Database): Promise<boolean> {
  const columns = await all<TableColumn>(db, 'PRAGMA table_info(users)');
  if (columns.length === 0) {
    await run(db, usersTable);
    return false;
  }
  if (columns.some((column) => column.name === 'password_hash')) return false;

  const legacyUsers = await all<LegacyUser>(
    db,
    'SELECT id, username, password, role FROM users ORDER BY id'
  );
  const migrated: MigratedUser[] = [];
  const legacyAdmin = legacyUsers.find((user) => user.role === 'admin');
  const initialAdminPassword = legacyAdmin
    ? process.env.ADMIN_INITIAL_PASSWORD ??
      (process.env.NODE_ENV === 'production' ? undefined : 'Admin@Secure2026!')
    : undefined;
  if (legacyAdmin && !initialAdminPassword) {
    throw new Error('Set ADMIN_INITIAL_PASSWORD before migrating an existing administrator account.');
  }
  if (
    initialAdminPassword &&
    (initialAdminPassword.length < 12 ||
      new TextEncoder().encode(initialAdminPassword).length > 72 ||
      !/[a-z]/.test(initialAdminPassword) ||
      !/[A-Z]/.test(initialAdminPassword) ||
      !/[0-9]/.test(initialAdminPassword) ||
      !/[^A-Za-z0-9]/.test(initialAdminPassword))
  ) {
    throw new Error('ADMIN_INITIAL_PASSWORD must meet the strong password requirements.');
  }
  let migratedAdmin: boolean = false;
  for (const user of legacyUsers) {
    const username = user.username?.trim().toLowerCase();
    if (!username || !/^[a-z0-9_]{3,30}$/.test(username)) continue;
    const isAdmin: boolean = user.role === 'admin' && !migratedAdmin;
    const password = isAdmin ? initialAdminPassword ?? '' : user.password ?? '';
    migrated.push({
      id: user.id,
      username,
      email: `${username}@legacy.invalid`,
      passwordHash: await bcrypt.hash(password, 12),
      role: isAdmin ? 'admin' : 'user',
    });
    migratedAdmin ||= isAdmin;
  }

  await run(db, 'BEGIN IMMEDIATE');
  try {
    await run(db, 'DROP TABLE IF EXISTS users_migration');
    await run(
      db,
      `CREATE TABLE users_migration (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
        is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`
    );
    for (const user of migrated) {
      await run(
        db,
        `INSERT INTO users_migration (id, username, email, password_hash, role, is_active)
         VALUES (?, ?, ?, ?, ?, 1)`,
        [user.id, user.username, user.email, user.passwordHash, user.role]
      );
    }
    await run(db, 'DROP TABLE users');
    await run(db, 'ALTER TABLE users_migration RENAME TO users');
    await run(db, 'COMMIT');
  } catch (error) {
    await run(db, 'ROLLBACK');
    throw error;
  }
  return true;
}

async function initialize(db: sqlite3.Database): Promise<void> {
  await run(db, 'PRAGMA foreign_keys = ON');
  await run(db, 'PRAGMA secure_delete = ON');
  const didMigrateUsers = await migrateUsers(db);
  if (didMigrateUsers) await run(db, 'VACUUM');
  await run(
    db,
    `CREATE TABLE IF NOT EXISTS user_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
      category TEXT NOT NULL CHECK (length(category) BETWEEN 1 AND 60),
      confidential_data TEXT NOT NULL CHECK (length(confidential_data) BETWEEN 1 AND 10000),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`
  );
  await run(
    db,
    `CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'FAILED')),
      timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`
  );
  await run(db, 'CREATE INDEX IF NOT EXISTS idx_records_user_id ON user_records(user_id)');
  await run(db, 'CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC)');

  const count = await get<{ total: number }>(db, 'SELECT COUNT(*) AS total FROM users');
  if ((count?.total ?? 0) === 0) {
    const initialPassword =
      process.env.ADMIN_INITIAL_PASSWORD ??
      (process.env.NODE_ENV === 'production' ? undefined : 'Admin@Secure2026!');
    if (
      !initialPassword ||
      initialPassword.length < 12 ||
      new TextEncoder().encode(initialPassword).length > 72 ||
      !/[a-z]/.test(initialPassword) ||
      !/[A-Z]/.test(initialPassword) ||
      !/[0-9]/.test(initialPassword) ||
      !/[^A-Za-z0-9]/.test(initialPassword)
    ) {
      throw new Error('Set ADMIN_INITIAL_PASSWORD to a strong password before initializing an empty production database.');
    }
    const passwordHash = await bcrypt.hash(initialPassword, 12);
    await run(
      db,
      `INSERT INTO users (username, email, password_hash, role)
       VALUES (?, ?, ?, ?)`,
      ['admin', 'admin@example.com', passwordHash, 'admin']
    );
  }
}

async function ensureInitialized(): Promise<sqlite3.Database> {
  const db = openDb();
  if (!globalForDb.__accountDbReady) {
    globalForDb.__accountDbReady = initialize(db);
  }
  await globalForDb.__accountDbReady;
  return db;
}

export async function dbGet<T>(sql: string, values: SqlValue[] = []): Promise<T | undefined> {
  const db = await ensureInitialized();
  return get<T>(db, sql, values);
}

export async function dbAll<T>(sql: string, values: SqlValue[] = []): Promise<T[]> {
  const db = await ensureInitialized();
  return all<T>(db, sql, values);
}

export async function dbRun(sql: string, values: SqlValue[] = []): Promise<RunResult> {
  const db = await ensureInitialized();
  return run(db, sql, values);
}
