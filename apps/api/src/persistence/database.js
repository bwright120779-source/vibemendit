const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');
const { SCHEMA } = require('./schema');

function defaultDatabasePath() {
  return path.resolve(__dirname, '../../../../data/vibemend.sqlite');
}

function createDatabase(databasePath = process.env.VIBEMEND_DATABASE_PATH || defaultDatabasePath()) {
  if (databasePath !== ':memory:') fs.mkdirSync(path.dirname(databasePath), { recursive: true });
  const database = new Database(databasePath);
  database.pragma('journal_mode = WAL');
  database.pragma('foreign_keys = ON');
  database.exec(SCHEMA);
  return database;
}

module.exports = { createDatabase, defaultDatabasePath };