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
  // Etapa 01.2 (M01) — colaboradores internos com login próprio.
  internal_users: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', email: 'TEXT NOT NULL',
    password_hash: 'TEXT NOT NULL', role: 'TEXT', department: 'TEXT',
    permissions: "JSONB NOT NULL DEFAULT '[]'", company_ids: "JSONB NOT NULL DEFAULT '[]'",
    department_id: 'TEXT',
    active: 'BOOLEAN NOT NULL DEFAULT true', last_login_at: 'TEXT',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  // Etapa 01.2 (M02) — papéis com permissões por módulo (modelos reutilizáveis).
  roles: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL',
    permissions: "JSONB NOT NULL DEFAULT '[]'", created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  // Etapa 01.3 (M03) — departamentos editáveis pelo proprietário.
  departments: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', description: 'TEXT',
    responsible_id: 'TEXT', responsible_type: "TEXT NOT NULL DEFAULT 'human'",
    sort_order: 'INTEGER NOT NULL DEFAULT 0',
    active: 'BOOLEAN NOT NULL DEFAULT true', archived_at: 'TEXT',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  // Etapa 01.3 (M04) — projetos internos e de cliente (colunas aditivas;
  // title/status legados preservados, status normalizado no servidor).
  projects: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', company_id: 'TEXT',
    contract_id: 'TEXT', status: "TEXT NOT NULL DEFAULT 'active'",
    description: 'TEXT', objective: 'TEXT', department_id: 'TEXT',
    department: 'TEXT', responsible_id: 'TEXT',
    responsible_type: "TEXT NOT NULL DEFAULT 'human'",
    member_ids: "JSONB NOT NULL DEFAULT '[]'",
    start_date: 'TEXT', due_date: 'TEXT', priority: "TEXT NOT NULL DEFAULT 'normal'",
    visibility: "TEXT NOT NULL DEFAULT 'internal'", archived_at: 'TEXT',
    created_by: 'TEXT', created_by_type: 'TEXT', updated_at: 'TEXT',
    created_at: 'TEXT NOT NULL',
  },
  // Etapa 01.3 (M05) — central de tarefas. project_id passa a opcional
  // (tarefas independentes); visibility='internal' nunca aparece ao cliente,
  // mesmo vinculada a um cliente/projeto do cliente.
  tasks: {
    id: 'TEXT PRIMARY KEY', project_id: 'TEXT', title: 'TEXT NOT NULL',
    status: "TEXT NOT NULL DEFAULT 'todo'", priority: "TEXT NOT NULL DEFAULT 'medium'",
    assignee_id: 'TEXT', due_date: 'TEXT', created_at: 'TEXT NOT NULL',
    description: 'TEXT', department_id: 'TEXT', department: 'TEXT',
    company_id: 'TEXT', parent_task_id: 'TEXT',
    creator_id: 'TEXT', creator_type: 'TEXT',
    assignee_type: "TEXT NOT NULL DEFAULT 'human'", assignee_agent_id: 'TEXT',
    participant_ids: "JSONB NOT NULL DEFAULT '[]'",
    start_date: 'TEXT', due_at: 'TEXT', due_time: 'TEXT',
    tags: "JSONB NOT NULL DEFAULT '[]'",
    result: 'TEXT', requires_approval: 'BOOLEAN NOT NULL DEFAULT false',
    approver_id: 'TEXT', approved_at: 'TEXT', completed_at: 'TEXT',
    version: 'INTEGER NOT NULL DEFAULT 1',
    visibility: "TEXT NOT NULL DEFAULT 'internal'",
    recurrence_id: 'TEXT', occurrence_key: 'TEXT',
    template_id: 'TEXT', archived_at: 'TEXT', updated_at: 'TEXT',
  },
  task_checklist: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', title: 'TEXT NOT NULL',
    done: 'BOOLEAN NOT NULL DEFAULT false', sort_order: 'INTEGER NOT NULL DEFAULT 0',
    created_at: 'TEXT', updated_at: 'TEXT',
  },
  task_comments: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', author: 'TEXT',
    body: 'TEXT NOT NULL', created_at: 'TEXT NOT NULL',
    author_id: 'TEXT', author_type: 'TEXT', visibility: "TEXT NOT NULL DEFAULT 'internal'",
  },
  // Etapa 01.3 (M06) — dependências, anexos (metadados/link), histórico,
  // aprovações, recorrências, modelos e notificações internas.
  task_dependencies: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', depends_on_task_id: 'TEXT NOT NULL',
    created_by: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  task_attachments: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT', project_id: 'TEXT',
    name: 'TEXT NOT NULL', url: 'TEXT', mime_type: 'TEXT',
    size_bytes: 'INTEGER', uploaded_by: 'TEXT', uploaded_by_type: 'TEXT',
    visibility: "TEXT NOT NULL DEFAULT 'internal'", created_at: 'TEXT NOT NULL',
  },
  task_history: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT', project_id: 'TEXT',
    actor_id: 'TEXT', actor_type: 'TEXT', action: 'TEXT NOT NULL',
    details: "JSONB NOT NULL DEFAULT '{}'", created_at: 'TEXT NOT NULL',
  },
  task_approvals: {
    id: 'TEXT PRIMARY KEY', task_id: 'TEXT NOT NULL', action: 'TEXT NOT NULL',
    approver_id: 'TEXT', approver_type: 'TEXT', notes: 'TEXT',
    delivery_version: 'INTEGER', created_at: 'TEXT NOT NULL',
  },
  task_recurrences: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', description: 'TEXT',
    frequency: 'TEXT NOT NULL', interval_count: 'INTEGER NOT NULL DEFAULT 1',
    weekdays: "JSONB NOT NULL DEFAULT '[]'", day_of_month: 'INTEGER',
    time_of_day: 'TEXT', start_date: 'TEXT', end_date: 'TEXT',
    department_id: 'TEXT', project_id: 'TEXT', company_id: 'TEXT',
    assignee_id: 'TEXT', assignee_type: "TEXT NOT NULL DEFAULT 'human'",
    priority: "TEXT NOT NULL DEFAULT 'normal'", tags: "JSONB NOT NULL DEFAULT '[]'",
    requires_approval: 'BOOLEAN NOT NULL DEFAULT false',
    active: 'BOOLEAN NOT NULL DEFAULT true', last_generated_key: 'TEXT',
    next_run_at: 'TEXT', created_by: 'TEXT', created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  task_templates: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', description: 'TEXT',
    kind: "TEXT NOT NULL DEFAULT 'project'", department_id: 'TEXT',
    items: "JSONB NOT NULL DEFAULT '[]'",
    active: 'BOOLEAN NOT NULL DEFAULT true',
    created_by: 'TEXT', created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  internal_notifications: {
    id: 'TEXT PRIMARY KEY', user_id: 'TEXT', kind: 'TEXT NOT NULL',
    title: 'TEXT NOT NULL', body: 'TEXT', task_id: 'TEXT', project_id: 'TEXT',
    // Etapa 01.4 (M07) — entidade relacionada, deduplicação e ator.
    entity_type: 'TEXT', entity_id: 'TEXT', company_id: 'TEXT',
    dedupe_key: 'TEXT', actor_id: 'TEXT', actor_type: 'TEXT',
    read_at: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  // Etapa 01.4 (M08) — compromissos internos registados (agenda da Minha
  // Rotina). Preparado para reuniões/automações futuras (kind/actor_type),
  // sem reuniões de IA nesta etapa.
  internal_appointments: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', description: 'TEXT',
    date: 'TEXT NOT NULL', time: 'TEXT', end_time: 'TEXT',
    department_id: 'TEXT', department: 'TEXT', company_id: 'TEXT',
    project_id: 'TEXT', assignee_id: 'TEXT',
    assignee_type: "TEXT NOT NULL DEFAULT 'human'",
    participant_ids: "JSONB NOT NULL DEFAULT '[]'",
    priority: "TEXT NOT NULL DEFAULT 'normal'",
    status: "TEXT NOT NULL DEFAULT 'agendado'",
    kind: "TEXT NOT NULL DEFAULT 'compromisso'",
    created_by: 'TEXT', created_by_type: 'TEXT',
    archived_at: 'TEXT', created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  // Etapa 01.5 (M09) — fundação do WorkLab AI Studio. Tabelas vazias nesta
  // etapa (sem execuções/reuniões/consumo fictícios); agentes nascem
  // desativados/aguardando configuração. Ativação só na Etapa 02.
  ai_agents: {
    id: 'TEXT PRIMARY KEY', slug: 'TEXT NOT NULL', name: 'TEXT NOT NULL',
    specialty: 'TEXT', department: 'TEXT', description: 'TEXT',
    responsibilities: "JSONB NOT NULL DEFAULT '[]'",
    status: "TEXT NOT NULL DEFAULT 'aguardando_configuracao'",
    autonomy_level: 'TEXT', planned_permissions: "JSONB NOT NULL DEFAULT '[]'",
    required_integrations: "JSONB NOT NULL DEFAULT '[]'",
    instructions: 'TEXT', provider: 'TEXT', model: 'TEXT',
    sort_order: 'INTEGER NOT NULL DEFAULT 0',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  ai_agent_executions: {
    id: 'TEXT PRIMARY KEY', agent_id: 'TEXT', task_id: 'TEXT', meeting_id: 'TEXT',
    status: "TEXT NOT NULL DEFAULT 'pendente'", input_summary: 'TEXT',
    output_summary: 'TEXT', error: 'TEXT', provider: 'TEXT', model: 'TEXT',
    tokens_input: 'INTEGER NOT NULL DEFAULT 0', tokens_output: 'INTEGER NOT NULL DEFAULT 0',
    cost_cents: 'INTEGER NOT NULL DEFAULT 0',
    started_at: 'TEXT', finished_at: 'TEXT', created_at: 'TEXT NOT NULL',
  },
  ai_meetings: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', objective: 'TEXT',
    participant_agent_ids: "JSONB NOT NULL DEFAULT '[]'",
    status: "TEXT NOT NULL DEFAULT 'planejada'", summary: 'TEXT',
    created_by: 'TEXT', scheduled_at: 'TEXT',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  ai_knowledge_items: {
    id: 'TEXT PRIMARY KEY', title: 'TEXT NOT NULL', body: 'TEXT',
    scope: "TEXT NOT NULL DEFAULT 'worklab'", company_id: 'TEXT',
    source: 'TEXT', created_by: 'TEXT',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  ai_usage: {
    id: 'TEXT PRIMARY KEY', agent_id: 'TEXT', execution_id: 'TEXT',
    provider: 'TEXT', model: 'TEXT',
    tokens_input: 'INTEGER NOT NULL DEFAULT 0', tokens_output: 'INTEGER NOT NULL DEFAULT 0',
    cost_cents: 'INTEGER NOT NULL DEFAULT 0', created_at: 'TEXT NOT NULL',
  },
  ai_automations: {
    id: 'TEXT PRIMARY KEY', name: 'TEXT NOT NULL', description: 'TEXT',
    schedule: 'TEXT', agent_id: 'TEXT',
    active: 'BOOLEAN NOT NULL DEFAULT false',
    created_by: 'TEXT', created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  ai_settings: {
    id: 'TEXT PRIMARY KEY', provider: 'TEXT', model: 'TEXT',
    monthly_budget_cents: 'INTEGER NOT NULL DEFAULT 10000',
    configured: 'BOOLEAN NOT NULL DEFAULT false',
    created_at: 'TEXT NOT NULL', updated_at: 'TEXT',
  },
  audit_log: {
    id: 'TEXT PRIMARY KEY', actor: 'TEXT', action: 'TEXT NOT NULL',
    company_id: 'TEXT', details: 'JSONB NOT NULL DEFAULT \'{}\'',
    created_at: 'TEXT NOT NULL',
  },
  // Suporte (não fazem parte do modelo de negócio, mas são necessárias):
  sessions: {
    token_hash: 'TEXT PRIMARY KEY', scope: "TEXT NOT NULL",
    company_id: 'TEXT', user_id: 'TEXT', expires_at: 'TEXT NOT NULL', created_at: 'TEXT NOT NULL',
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
const ARRAY_JSONB_COLS = new Set(['permissions', 'company_ids', 'member_ids', 'participant_ids', 'tags', 'weekdays', 'items', 'responsibilities', 'planned_permissions', 'required_integrations', 'participant_agent_ids']); // participant_ids também em internal_appointments (01.4)
const JSONB_COLS = new Set(['custom_fields', 'field_mapping', 'details', ...ARRAY_JSONB_COLS]);
const NUMERIC_COLS = new Set(['spend']);
const INT_COLS = new Set(['impressions', 'clicks', 'leads_count', 'reach', 'received', 'imported', 'duplicates', 'invalid', 'value_cents', 'amount_cents', 'months', 'unread_count', 'sort_order', 'version', 'delivery_version', 'interval_count', 'day_of_month', 'size_bytes', 'tokens_input', 'tokens_output', 'cost_cents', 'monthly_budget_cents']);
const BOOL_COLS = new Set(['done', 'paid', 'active', 'requires_approval', 'configured']);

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
  // Etapa 01.2 — M01/M02 (só aditivas): sessões ligadas ao colaborador e
  // índice único de e-mail interno (case-insensitive).
  await pool.query('ALTER TABLE "sessions" ADD COLUMN IF NOT EXISTS "user_id" TEXT');
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS "internal_users_email_lower_idx" ON "internal_users" (LOWER(email))');
  // Etapa 01.3 — M03..M06, só aditivas: acrescenta qualquer coluna nova de
  // COLUMNS a tabelas já existentes (sem DROP, sem reescrever dados).
  for (const table of TABLES) {
    for (const [col, type] of Object.entries(COLUMNS[table])) {
      const baseType = type.replace(/ PRIMARY KEY/i, '').replace(/ NOT NULL/i, '');
      await pool.query(`ALTER TABLE "${table}" ADD COLUMN IF NOT EXISTS "${col}" ${baseType}`);
    }
  }
  // Tarefas independentes: project_id deixa de ser obrigatório.
  await pool.query('ALTER TABLE "tasks" ALTER COLUMN "project_id" DROP NOT NULL');
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS "departments_name_lower_idx" ON "departments" (LOWER(name))');
  // Recorrências idempotentes: uma ocorrência por regra/data, mesmo após
  // reinício do servidor ou geração concorrente.
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS "tasks_recurrence_occurrence_idx" ON "tasks" (recurrence_id, occurrence_key)');
  await pool.query('CREATE INDEX IF NOT EXISTS "tasks_assignee_idx" ON "tasks" (assignee_id)');
  await pool.query('CREATE INDEX IF NOT EXISTS "tasks_company_idx" ON "tasks" (company_id)');
  await pool.query('CREATE INDEX IF NOT EXISTS "tasks_department_idx" ON "tasks" (department_id)');
  // Etapa 01.4 — M07/M08, só aditivas: colunas novas entram pelo ciclo
  // genérico acima; índices de notificações/compromissos (dedupe único
  // parcial: NULLs não colidem).
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS "internal_notifications_dedupe_idx" ON "internal_notifications" (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL');
  await pool.query('CREATE INDEX IF NOT EXISTS "internal_notifications_user_idx" ON "internal_notifications" (user_id, read_at)');
  await pool.query('CREATE INDEX IF NOT EXISTS "internal_appointments_date_idx" ON "internal_appointments" (date, assignee_id)');
  // Etapa 01.5 — M09: índices da fundação do AI Studio (slug único do
  // agente; filtros por agente/status/data nas listagens futuras).
  await pool.query('CREATE UNIQUE INDEX IF NOT EXISTS "ai_agents_slug_idx" ON "ai_agents" (slug)');
  await pool.query('CREATE INDEX IF NOT EXISTS "ai_agents_department_idx" ON "ai_agents" (department, status)');
  await pool.query('CREATE INDEX IF NOT EXISTS "ai_agent_executions_agent_idx" ON "ai_agent_executions" (agent_id, created_at)');
  await pool.query('CREATE INDEX IF NOT EXISTS "ai_usage_agent_idx" ON "ai_usage" (agent_id, created_at)');
  await pool.query('CREATE INDEX IF NOT EXISTS "ai_knowledge_scope_idx" ON "ai_knowledge_items" (scope, company_id)');
}

function pgRow(table, row) {
  // Converte JSONB/números/booleans vindos do pg para o formato comum.
  if (!row) return null;
  const out = { ...row };
  for (const col of Object.keys(out)) {
    if (JSONB_COLS.has(col) && typeof out[col] === 'string') {
      try { out[col] = JSON.parse(out[col]); } catch { out[col] = ARRAY_JSONB_COLS.has(col) ? [] : {}; }
    }
    if (NUMERIC_COLS.has(col) && out[col] !== null && out[col] !== undefined) out[col] = Number(out[col]);
    if (INT_COLS.has(col) && out[col] !== null && out[col] !== undefined) out[col] = Number(out[col]);
  }
  return out;
}

function pgValue(col, value) {
  if (value === undefined) return null;
  if (JSONB_COLS.has(col)) return JSON.stringify(value == null ? (ARRAY_JSONB_COLS.has(col) ? [] : {}) : value);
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
    if (JSONB_COLS.has(col) && out[col] === undefined) out[col] = ARRAY_JSONB_COLS.has(col) ? [] : {};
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
    ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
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
    ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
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
    ? 'company_id' : table === 'sessions' ? 'token_hash' : 'id';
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
