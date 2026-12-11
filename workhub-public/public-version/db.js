// db.js — Camada de dados do WorkHub público. (fix sessões v2 — 10 dez 2026)
// Duas implementações com a MESMA interface:
//  - Postgres (via `pg`), quando DATABASE_URL está definida — OBRIGATÓRIO em produção (Railway).
//  - Arquivo JSON local em ./data/workhub-data.json, quando DATABASE_URL NÃO está definida
//    — apenas para desenvolvimento local. Nunca usar em produção.
//
// Tabelas/coleções (mesmos nomes nos dois modos): ver COLUMNS abaixo.
// Tabelas extras de suporte: sessions, company_access, owner_settings.
//
// Convenções:
//  - ids: UUID (crypto.randomUUID)
//  - datas: strings ISO 8601
//  - objetos (custom_fields, field_mapping): JSONB no Postgres, objeto no JSON
//  - booleanos: BOOLEAN no Postgres, boolean no JSON

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_FILE = path.join(__dirname, 'data', 'workhub-data.json');
const usePostgres = Boolean(process.env.DATABASE_URL);

let pool = null;
if (usePostgres) {
  // eslint-disable-next-line global-require
  const { Pool } = require('pg');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL && process.env.DATABASE_URL.includes('railway')
      ? { rejectUnauthorized: false }
      : undefined,
  });
}

// Colunas por tabela (ordem de criação). Tipos SQL; no modo JSON são só documentação.
const COLUMNS = {
  companies: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', contact_name: 'TEXT',
    email: 'TEXT', status: "TEXT NOT NULL DEFAULT 'pending_approval'",
    status_reason: 'TEXT', status_reason_at: 'TEXT',
    created_at: 'TEXT NOT NULL',
  },
  leads: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', name: 'TEXT',
    phone: 'TEXT', email: 'TEXT', company_name: 'TEXT',
    stage: "TEXT NOT NULL DEFAULT 'novo'", source: 'TEXT',
    value_cents: 'INTEGER NOT NULL DEFAULT 0', assigned_to: 'TEXT',
    meta_lead_id: 'TEXT', meta_campaign_id: 'TEXT', meta_campaign_name: 'TEXT',
    campaign: 'TEXT', adset: 'TEXT', ad: 'TEXT', lead_date: 'TEXT',
    notes: 'TEXT', custom_fields: 'JSONB NOT NULL DEFAULT \'{}\'',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT NOT NULL',
  },
  followups: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', lead_id: 'TEXT',
    title: 'TEXT NOT NULL', due_at: 'TEXT', done: 'BOOLEAN NOT NULL DEFAULT false',
    created_at: 'TEXT NOT NULL',
  },
  team_members: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', name: 'TEXT NOT NULL',
    role: 'TEXT', email: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  meta_configs: {
    company_id: 'TEXT PRIMARY KEY', ad_account_id: 'TEXT', page_name: 'TEXT',
    page_id: 'TEXT', form_name: 'TEXT', form_id: 'TEXT',
    // Campanha escolhida (OAuth): o relatório e a sincronização mostram
    // só esta campanha, e não todas as que usam o formulário.
    campaign_id: 'TEXT', campaign_name: 'TEXT',
    field_mapping: 'JSONB NOT NULL DEFAULT \'{}\'', status: 'TEXT',
    last_sync_at: 'TEXT',
    // Ligação OAuth com o Facebook (ver server.js — secção Meta OAuth).
    facebook_user_id: 'TEXT', facebook_user_name: 'TEXT',
    connected_at: 'TEXT', oauth_status: 'TEXT',
  },
  meta_campaigns: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', name: 'TEXT NOT NULL',
    spend: 'NUMERIC NOT NULL DEFAULT 0', impressions: 'INTEGER NOT NULL DEFAULT 0',
    clicks: 'INTEGER NOT NULL DEFAULT 0', leads_count: 'INTEGER NOT NULL DEFAULT 0',
    start_date: 'TEXT', end_date: 'TEXT',
    meta_campaign_id: 'TEXT', reach: 'INTEGER NOT NULL DEFAULT 0',
    status: 'TEXT', updated_at: 'TEXT',
  },
  // Token de acesso do Facebook por empresa (OAuth). O token NUNCA é
  // devolvido ao frontend: fica encriptado (AES-256-GCM) no servidor.
  meta_oauth_tokens: {
    company_id: 'TEXT PRIMARY KEY', access_token_encrypted: 'TEXT',
    token_expires_at: 'TEXT', scopes: 'TEXT',
    facebook_user_id: 'TEXT', facebook_user_name: 'TEXT',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  // Token de acesso da Página por empresa (para o webhook leadgen e para
  // ler os leads do formulário). Também encriptado.
  meta_page_tokens: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', page_id: 'TEXT NOT NULL',
    page_name: 'TEXT', access_token_encrypted: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  meta_sync_log: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', kind: 'TEXT',
    received: 'INTEGER NOT NULL DEFAULT 0', imported: 'INTEGER NOT NULL DEFAULT 0',
    duplicates: 'INTEGER NOT NULL DEFAULT 0', invalid: 'INTEGER NOT NULL DEFAULT 0',
    // Nota com a causa quando algo falha (ex.: erro do Meta, lead sem
    // nome/telefone, lead de outra campanha). Sem ela, as falhas eram
    // invisíveis no Registo de sincronizações.
    note: 'TEXT',
    created_at: 'TEXT NOT NULL',
  },
  custom_fields: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', key: 'TEXT NOT NULL',
    label: 'TEXT NOT NULL', type: "TEXT NOT NULL DEFAULT 'text'",
    created_at: 'TEXT NOT NULL',
  },
  contracts: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT', title: 'TEXT NOT NULL',
    value_cents: 'INTEGER NOT NULL DEFAULT 0', months: 'INTEGER',
    status: "TEXT NOT NULL DEFAULT 'active'", created_at: 'TEXT NOT NULL',
    start_date: 'TEXT', notes: 'TEXT',
  },
  finance_entries: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT', kind: "TEXT NOT NULL DEFAULT 'receivable'",
    description: 'TEXT NOT NULL', amount_cents: 'INTEGER NOT NULL DEFAULT 0',
    due_date: 'TEXT', paid: 'BOOLEAN NOT NULL DEFAULT false',
    contract_id: 'TEXT',
    created_at: 'TEXT NOT NULL',
  },
  whatsapp_conversations: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', lead_id: 'TEXT',
    contact_name: 'TEXT', phone: 'TEXT', created_at: 'TEXT NOT NULL',
    // Ligação oficial (Cloud API): id do WhatsApp do contacto, última
    // mensagem do cliente (janela de 24 h do Meta), não lidas e atualização.
    wa_id: 'TEXT', last_customer_message_at: 'TEXT',
    updated_at: 'TEXT', unread_count: 'INTEGER NOT NULL DEFAULT 0',
  },
  whatsapp_messages: {
    id: 'TEXT PRIMARY KEY', conversation_id: 'TEXT NOT NULL',
    direction: "TEXT NOT NULL DEFAULT 'in'", body: 'TEXT NOT NULL',
    created_at: 'TEXT NOT NULL',
    // Envio oficial: id da mensagem no Meta, estado (sent/delivered/read)
    // e tipo (text ou template — modelo aprovado fora da janela de 24 h).
    wa_message_id: 'TEXT', status: 'TEXT', kind: 'TEXT', template_name: 'TEXT',
  },
  whatsapp_quick_replies: {
    id: 'TEXT PRIMARY KEY', company_id: 'TEXT NOT NULL', title: 'TEXT NOT NULL',
    body: 'TEXT NOT NULL',
  },
  whatsapp_settings: {
    company_id: 'TEXT PRIMARY KEY', phone_number: 'TEXT', waba_id: 'TEXT',
    phone_number_id: 'TEXT', status: 'TEXT',
    // Ligação oficial (Cloud API): token de utilizador do sistema encriptado
    // (AES-256-GCM, como os tokens do Meta — nunca devolvido ao frontend),
    // nome do número e datas da verificação por WhatsApp (OTP via WhatsApp).
    system_user_token_encrypted: 'TEXT', display_name: 'TEXT',
    verified_at: 'TEXT', code_sent_at: 'TEXT',
  },
  internal_members: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', area: 'TEXT', role: 'TEXT',
  },
  projects: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', company_id: 'TEXT',
    contract_id: 'TEXT', status: "TEXT NOT NULL DEFAULT 'active'",
    created_at: 'TEXT NOT NULL',
  },
  tasks: {
    id: 'TEXT PRIMARY KEY', project_id: 'TEXT NOT NULL', title: 'TEXT NOT NULL',
    status: "TEXT NOT NULL DEFAULT 'todo'", priority: "TEXT NOT NULL DEFAULT 'medium'",
    assignee_id: 'TEXT', due_date: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  task_checklist: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', title: 'TEXT NOT NULL',
    done: 'BOOLEAN NOT NULL DEFAULT false',
  },
  task_comments: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', author: 'TEXT',
    body: 'TEXT NOT NULL', created_at: 'TEXT NOT NULL',
  },
  audit_log: {
    id: 'TEXT PRIMARY KEY', actor: 'TEXT', action: 'TEXT NOT NULL',
    company_id: 'TEXT', details: 'JSONB NOT NULL DEFAULT \'{}\'',
    created_at: 'TEXT NOT NULL',
  },
  // Suporte (não fazem parte do modelo de negócio, mas são necessárias):
  sessions: {
    token_hash: 'TEXT PRIMARY KEY', scope: "TEXT NOT NULL",
    company_id: 'TEXT', expires_at: 'TEXT NOT NULL', created_at: 'TEXT NOT NULL',
  },
  company_access: {
    company_id: 'TEXT PRIMARY KEY', email: 'TEXT NOT NULL',
    code_hash: 'TEXT NOT NULL', active: 'BOOLEAN NOT NULL DEFAULT true',
  },
  owner_settings: {
    id: 'TEXT PRIMARY KEY', pin_hash: 'TEXT',
  },
};

const TABLES = Object.keys(COLUMNS);
const JSONB_COLS = new Set(['custom_fields', 'field_mapping', 'details']);
const NUMERIC_COLS = new Set(['spend']);
const INT_COLS = new Set(['impressions', 'clicks', 'leads_count', 'reach', 'received', 'imported', 'duplicates', 'invalid', 'value_cents', 'amount_cents', 'months', 'unread_count']);
const BOOL_COLS = new Set(['done', 'paid', 'active']);

function nowIso() { return new Date().toISOString(); }
function newId() { return crypto.randomUUID(); }

// ---------------------------------------------------------------------------
// Modo Postgres
// ---------------------------------------------------------------------------
async function initPostgres() {
  for (const table of TABLES) {
    const defs = Object.entries(COLUMNS[table])
      .map(([col, type]) => `"${col}" ${type}`)
      .join(', ');
    await pool.query(`CREATE TABLE IF NOT EXISTS "${table}" (${defs})`);
  }
  // Migração defensiva: a tabela sessions não tem coluna id, mas versões
  // anteriores do insert() tentavam gravar uma. Garante que a coluna existe
  // para que o login não falhe, seja qual for a versão do insert em execução.
  await pool.query('ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "id" TEXT');
  // Colunas acrescentadas depois da criação inicial (contrato da API do Muse).
  await pool.query('ALTER TABLE "companies" ADD COLUMN IF NOT EXISTS "status_reason" TEXT');
  await pool.query('ALTER TABLE "companies" ADD COLUMN IF NOT EXISTS "status_reason_at" TEXT');
  await pool.query('ALTER TABLE "contracts" ADD COLUMN IF NOT EXISTS "start_date" TEXT');
  await pool.query('ALTER TABLE "contracts" ADD COLUMN IF NOT EXISTS "notes" TEXT');
  await pool.query('ALTER TABLE "finance_entries" ADD COLUMN IF NOT EXISTS "contract_id" TEXT');
  // Valor por lead e responsável (equipa) — Dashboard do cliente como no Muse.
  await pool.query('ALTER TABLE "leads" ADD COLUMN IF NOT EXISTS "value_cents" INTEGER NOT NULL DEFAULT 0');
  await pool.query('ALTER TABLE "leads" ADD COLUMN IF NOT EXISTS "assigned_to" TEXT');
  // Ligação OAuth com o Facebook — colunas novas da Meta.
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "facebook_user_id" TEXT');
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "facebook_user_name" TEXT');
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "connected_at" TEXT');
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "oauth_status" TEXT');
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "campaign_id" TEXT');
  await pool.query('ALTER TABLE "meta_configs" ADD COLUMN IF NOT EXISTS "campaign_name" TEXT');
  await pool.query('ALTER TABLE "meta_campaigns" ADD COLUMN IF NOT EXISTS "meta_campaign_id" TEXT');
  await pool.query('ALTER TABLE "meta_campaigns" ADD COLUMN IF NOT EXISTS "reach" INTEGER NOT NULL DEFAULT 0');
  await pool.query('ALTER TABLE "meta_campaigns" ADD COLUMN IF NOT EXISTS "status" TEXT');
  await pool.query('ALTER TABLE "meta_campaigns" ADD COLUMN IF NOT EXISTS "updated_at" TEXT');
  // Nota no registo de sincronizações (diagnóstico do webhook/sync).
  await pool.query('ALTER TABLE "meta_sync_log" ADD COLUMN IF NOT EXISTS "note" TEXT');
  // Ligação oficial do WhatsApp (Cloud API) — colunas novas.
  await pool.query('ALTER TABLE "whatsapp_settings" ADD COLUMN IF NOT EXISTS "system_user_token_encrypted" TEXT');
  await pool.query('ALTER TABLE "whatsapp_settings" ADD COLUMN IF NOT EXISTS "display_name" TEXT');
  await pool.query('ALTER TABLE "whatsapp_settings" ADD COLUMN IF NOT EXISTS "verified_at" TEXT');
  await pool.query('ALTER TABLE "whatsapp_settings" ADD COLUMN IF NOT EXISTS "code_sent_at" TEXT');
  await pool.query('ALTER TABLE "whatsapp_conversations" ADD COLUMN IF NOT EXISTS "wa_id" TEXT');
  await pool.query('ALTER TABLE "whatsapp_conversations" ADD COLUMN IF NOT EXISTS "last_customer_message_at" TEXT');
  await pool.query('ALTER TABLE "whatsapp_conversations" ADD COLUMN IF NOT EXISTS "updated_at" TEXT');
  await pool.query('ALTER TABLE "whatsapp_conversations" ADD COLUMN IF NOT EXISTS "unread_count" INTEGER NOT NULL DEFAULT 0');
  await pool.query('ALTER TABLE "whatsapp_messages" ADD COLUMN IF NOT EXISTS "wa_message_id" TEXT');
  await pool.query('ALTER TABLE "whatsapp_messages" ADD COLUMN IF NOT EXISTS "status" TEXT');
  await pool.query('ALTER TABLE "whatsapp_messages" ADD COLUMN IF NOT EXISTS "kind" TEXT');
  await pool.query('ALTER TABLE "whatsapp_messages" ADD COLUMN IF NOT EXISTS "template_name" TEXT');
}

function pgRow(table, row) {
  // Converte JSONB/números/booleans vindos do pg para o formato comum.
  if (!row) return null;
  const out = { ...row };
  for (const col of Object.keys(out)) {
    if (JSONB_COLS.has(col) && typeof out[col] === 'string') {
      try { out[col] = JSON.parse(out[col]); } catch { out[col] = {}; }
    }
    if (NUMERIC_COLS.has(col) && out[col] !== null && out[col] !== undefined) out[col] = Number(out[col]);
    if (INT_COLS.has(col) && out[col] !== null && out[col] !== undefined) out[col] = Number(out[col]);
  }
  return out;
}

function pgValue(col, value) {
  if (value === undefined) return null;
  if (JSONB_COLS.has(col)) return JSON.stringify(value || {});
  return value;
}

function whereClause(where, startIdx) {
  const keys = Object.keys(where || {});
  if (!keys.length) return { sql: '', values: [] };
  const sql = ' WHERE ' + keys.map((k, i) => `"${k}" = $${startIdx + i}`).join(' AND ');
  return { sql, values: keys.map((k) => pgValue(k, where[k])) };
}

// ---------------------------------------------------------------------------
// Modo JSON local (apenas desenvolvimento)
// ---------------------------------------------------------------------------
let jsonData = null;

function emptyJsonData() {
  const d = {};
  for (const t of TABLES) d[t] = t === 'owner_settings' ? [] : [];
  // sessions / company_access / owner_settings também são arrays no JSON.
  return d;
}

function loadJson() {
  if (jsonData) return jsonData;
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    jsonData = JSON.parse(raw);
    for (const t of TABLES) if (!Array.isArray(jsonData[t])) jsonData[t] = [];
  } catch {
    jsonData = emptyJsonData();
  }
  return jsonData;
}

function saveJson() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(jsonData, null, 2));
}

function jsonMatches(row, where) {
  return Object.entries(where || {}).every(([k, v]) => {
    if (v === undefined) return true;
    if (v === null) return row[k] === null || row[k] === undefined;
    return row[k] === v;
  });
}

function jsonRow(table, row) {
  if (!row) return null;
  const out = { ...row };
  for (const col of Object.keys(out)) {
    if (JSONB_COLS.has(col) && out[col] === undefined) out[col] = {};
    if (NUMERIC_COLS.has(col) && out[col] != null) out[col] = Number(out[col]);
    if (INT_COLS.has(col) && out[col] != null) out[col] = Number(out[col]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Interface única (usada pelo server.js nos dois modos)
// ---------------------------------------------------------------------------
async function init() {
  if (usePostgres) await initPostgres();
  else loadJson();
}

function isPostgres() { return usePostgres; }

async function list(table, where = {}) {
  if (usePostgres) {
    const { sql, values } = whereClause(where, 1);
    const order = ('created_at' in COLUMNS[table]) ? ' ORDER BY created_at DESC NULLS LAST' : '';
    const res = await pool.query(`SELECT * FROM "${table}"${sql}${order}`, values);
    return res.rows.map((r) => pgRow(table, r));
  }
  const data = loadJson();
  // Ordena por created_at desc quando a coluna existe; senão mantém a ordem de inserção.
  return data[table]
    .filter((r) => jsonMatches(r, where))
    .map((r) => jsonRow(table, r))
    .sort((a, b) => String(b.created_at || '') .localeCompare(String(a.created_at || '')));
}

async function findOne(table, where = {}) {
  const rows = await list(table, where);
  return rows[0] || null;
}

async function get(table, id) {
  if (usePostgres) {
    const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
      ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
    const res = await pool.query(`SELECT * FROM "${table}" WHERE "${pk}" = $1`, [id]);
    return pgRow(table, res.rows[0]);
  }
  const data = loadJson();
  const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
    ? 'company_id' : 'id';
  return jsonRow(table, data[table].find((r) => r[pk] === id) || null);
}

async function insert(table, row) {
  const record = { ...row };
  const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
    ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
  if (!record[pk]) record[pk] = newId();
  if (pk !== 'id') delete record.id; // sessions/company_access/etc. não têm coluna id própria
  if ('created_at' in COLUMNS[table] && !record.created_at) record.created_at = nowIso();
  if (table === 'leads' && !record.updated_at) record.updated_at = nowIso();
  if (table === 'sessions' && !record.created_at) record.created_at = nowIso();

  if (usePostgres) {
    const cols = Object.keys(record);
    const placeholders = cols.map((_, i) => `$${i + 1}`).join(', ');
    const values = cols.map((c) => pgValue(c, record[c]));
    const res = await pool.query(
      `INSERT INTO "${table}" (${cols.map((c) => `"${c}"`).join(', ')}) VALUES (${placeholders}) RETURNING *`,
      values,
    );
    return pgRow(table, res.rows[0]);
  }
  const data = loadJson();
  data[table].push(jsonRow(table, record));
  saveJson();
  return jsonRow(table, record);
}

async function update(table, id, patch) {
  const changes = { ...patch };
  if (table === 'leads') changes.updated_at = nowIso();
  delete changes.id;
  // Só os leads nunca mudam de empresa via update genérico; o dono pode
  // mover um contrato para outra empresa pelo PUT de contratos (server.js).
  if (table === 'leads') delete changes.company_id;

  if (usePostgres) {
    const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
      ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
    const cols = Object.keys(changes);
    if (!cols.length) return get(table, id);
    const setSql = cols.map((c, i) => `"${c}" = $${i + 1}`).join(', ');
    const res = await pool.query(
      `UPDATE "${table}" SET ${setSql} WHERE "${pk}" = $${cols.length + 1} RETURNING *`,
      [...cols.map((c) => pgValue(c, changes[c])), id],
    );
    return pgRow(table, res.rows[0]);
  }
  const data = loadJson();
  const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
    ? 'company_id' : 'id';
  const row = data[table].find((r) => r[pk] === id);
  if (!row) return null;
  Object.assign(row, changes);
  saveJson();
  return jsonRow(table, row);
}

async function upsert(table, keyField, row) {
  // Insere ou atualiza pela chave (ex.: company_id em meta_configs / whatsapp_settings).
  const existing = await findOne(table, { [keyField]: row[keyField] });
  if (!existing) return insert(table, row);
  const patch = { ...row };
  delete patch[keyField];
  return update(table, row[keyField], patch);
}

async function remove(table, id) {
  if (usePostgres) {
    const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
      ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
    await pool.query(`DELETE FROM "${table}" WHERE "${pk}" = $1`, [id]);
    return true;
  }
  const data = loadJson();
  const pk = table === 'meta_configs' || table === 'whatsapp_settings' || table === 'company_access' || table === 'meta_oauth_tokens'
    ? 'company_id' : 'id';
  data[table] = data[table].filter((r) => r[pk] !== id);
  saveJson();
  return true;
}

async function count(table, where = {}) {
  const rows = await list(table, where);
  return rows.length;
}

// --- Sessões ---------------------------------------------------------------
async function createSession(session) {
  return insert('sessions', session);
}

async function findSession(tokenHash) {
  return findOne('sessions', { token_hash: tokenHash });
}

async function deleteSession(tokenHash) {
  return remove('sessions', tokenHash);
}

// --- Acesso do cliente (email + código) ------------------------------------
async function getCompanyAccess(companyId) {
  return get('company_access', companyId);
}

async function setCompanyAccess(companyId, access) {
  return upsert('company_access', 'company_id', { company_id: companyId, ...access });
}

// --- PIN do dono ------------------------------------------------------------
async function getOwnerPinHash() {
  const row = await findOne('owner_settings', { id: 'owner' });
  return row ? row.pin_hash || null : null;
}

async function setOwnerPinHash(pinHash) {
  return upsert('owner_settings', 'id', { id: 'owner', pin_hash: pinHash });
}

// --- Auditoria ---------------------------------------------------------------
async function audit(actor, action, companyId, details) {
  try {
    await insert('audit_log', { actor: actor || 'sistema', action, company_id: companyId || null, details: details || {} });
  } catch (e) {
    // Auditoria nunca deve derrubar a operação principal.
    console.error('[audit] falhou:', e.message);
  }
}

async function close() {
  if (pool) await pool.end();
}

module.exports = {
  init, isPostgres, list, findOne, get, insert, update, upsert, remove, count,
  createSession, findSession, deleteSession,
  getCompanyAccess, setCompanyAccess, getOwnerPinHash, setOwnerPinHash,
  audit, close, TABLES, nowIso, newId,
};
