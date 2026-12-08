const path = require('path');
const dialect = (process.env.DB_DIALECT || 'sqlite').toLowerCase();

let impl;

if (dialect === 'mysql' || dialect === 'mariadb') {
  const mysql = require('mysql2/promise');

  // TLS включается переменной DB_SSL=true (для managed MySQL / внешней БД).
  // Для самоподписанных сертификатов задайте DB_SSL_SKIP_VERIFY=true (шифрование есть, проверки CA нет).
  const ssl = process.env.DB_SSL === 'true'
    ? { minVersion: 'TLSv1.2', rejectUnauthorized: process.env.DB_SSL_SKIP_VERIFY !== 'true' }
    : undefined;

  let opts;

  if (process.env.DATABASE_URL) {
    // mysql2 принимает строку, но опции добавляются только через query-параметры.
    const url = new URL(process.env.DATABASE_URL);
    if (!url.searchParams.has('allowPublicKeyRetrieval')) {
      url.searchParams.set('allowPublicKeyRetrieval', 'true');
    }
    opts = url.toString();
  } else {
    opts = {
      host: process.env.DB_HOST,
      port: Number(process.env.DB_PORT) || 3306,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      waitForConnections: true,
      connectionLimit: 10,
      // 👇 ключевая опция, из-за которой падало приложение
      allowPublicKeyRetrieval: true
    };
  }

  // ssl применяем только если задан и это объектный конфиг.
  // Для строкового DATABASE_URL параметр ssl нужно указывать прямо в URL (?ssl=true).
  if (ssl && typeof opts === 'object') {
    opts.ssl = ssl;
  }

  const pool = mysql.createPool(opts);
  impl = {
    dialect: 'mysql',
    async all(sql, params = []) { const [r] = await pool.query(sql, params); return r; },
    async get(sql, params = []) { const [r] = await pool.query(sql, params); return r[0]; },
    async run(sql, params = []) { const [r] = await pool.query(sql, params); return { lastInsertRowid: r.insertId, changes: r.affectedRows }; },
    async exec(sql) { await pool.query(sql); }
  };
} else {
  const Database = require('better-sqlite3');
  const db = new Database(process.env.DB_PATH || path.join(__dirname, 'garmonia.db'));
  db.pragma('journal_mode = WAL');
  impl = {
    dialect: 'sqlite',
    async all(sql, params = []) { return db.prepare(sql).all(...params); },
    async get(sql, params = []) { return db.prepare(sql).get(...params); },
    async run(sql, params = []) { const r = db.prepare(sql).run(...params); return { lastInsertRowid: Number(r.lastInsertRowid), changes: r.changes }; },
    async exec(sql) { db.exec(sql); }
  };
}

module.exports = impl;
