// server.js — WorkHub público (standalone).
// Node.js puro (módulo `http` embutido), sem framework. Única dependência: `pg`.
// Serve os arquivos estáticos de ./public e toda a API em /api/* e /webhook/lead.
//
// Segurança (lado do servidor, nunca confiar no cliente):
//  - Sessões: token aleatório (crypto.randomBytes), guardado com hash sha256, 30 dias.
//  - Acesso do cliente: email + código, código guardado com hash scrypt por empresa.
//  - PIN do dono: guardado com hash scrypt; nunca registado em log.
//  - Isolamento: TODA consulta de cliente filtra por company_id da sessão no servidor.
//    Pedir outra company_id devolve 403. Cliente nunca alcança /api/owner/*.
//  - Empresas suspensas/fechadas: login bloqueado, webhook bloqueado, dados não devolvidos.
//  - Etapa 01.1 (WorkLab AI Studio): projetos com company_id NULL (internos da
//    agência) e /api/crm/internal-members NÃO são acessíveis a clientes (403/404);
//    logins com rate limiting (10 falhadas/15 min por identificador, 15 min de
//    bloqueio); CORS restrito ao domínio próprio + headers de segurança.
//  - Etapa 01.3: departamentos, projetos e central de tarefas (ver módulo
//    OPS abaixo); tarefa interna vinculada a cliente nunca aparece ao cliente.
//  - Etapa 01.2: três âmbitos (owner/internal/client). Colaboradores internos
//    têm login próprio (email + senha scrypt) e permissões por módulo e
//    operação validadas NO BACKEND em cada endpoint. Por padrão, nenhum
//    colaborador tem financeiro, contratos, configurações sensíveis nem
//    clientes não atribuídos. Desativar revoga as sessões de imediato.

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const db = require('./db');

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_SECRET = process.env.SESSION_SECRET || 'workhub-dev-secret-mude-em-producao';
// Etapa 01.6: seed demo SÓ com SEED_DEMO=true explícito. Sem a variável,
// nada fictício é criado (produção segura por omissão).
const SEED_DEMO = (process.env.SEED_DEMO || 'false').toLowerCase() === 'true';

const STAGES = ['novo', 'em_atendimento', 'qualificado', 'proposta_enviada', 'em_negociacao', 'venda_realizada', 'perdido'];
const COMPANY_STATUSES = ['pending_approval', 'active', 'suspended', 'closed'];
const SESSION_DAYS = 30;

// ---------------------------------------------------------------------------
// Etapa 01.1 — Segurança: CORS restrito, headers de segurança e rate limiting
// de login. A API é servida na mesma origem do frontend, por isso o CORS só
// precisa de aceitar o domínio próprio (BASE_URL), o domínio Railway e
// localhost em desenvolvimento. O `*` anterior permitia que qualquer site
// fizesse pedidos autenticados a partir do navegador do utilizador.
// ---------------------------------------------------------------------------
function allowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return null;
  let host = '';
  try { host = new URL(origin).hostname.toLowerCase(); } catch { return null; }
  const baseHost = (process.env.BASE_URL || '').replace(/^https?:\/\//, '').split('/')[0].toLowerCase();
  const allowed = new Set([
    baseHost,
    'workhubcrm.com.br', 'www.workhubcrm.com.br',
    'workhub-public-production.up.railway.app',
    'localhost', '127.0.0.1',
  ].filter(Boolean));
  return allowed.has(host) ? origin : null;
}
function securityHeaders(req) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'same-origin',
  };
  const origin = allowedOrigin(req);
  if (origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
    headers['Vary'] = 'Origin';
  }
  return headers;
}

// Rate limiting de login (em memória, por processo): 10 tentativas falhadas
// em 15 minutos por (IP, identificador) bloqueiam o identificador por 15
// minutos; 30 falhadas em 15 minutos por IP bloqueiam o IP por 15 minutos.
// O contador é limpo no login com sucesso. Sem isto, o PIN do dono (curto)
// e o código do cliente podiam ser atacados por força bruta sem travão.
const LOGIN_MAX_ATTEMPTS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const LOGIN_MAX_IP_ATTEMPTS = 30;
const loginFailures = new Map(); // chave -> { count, firstAt, lockedUntil }
function clientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'unknown';
}
function loginRateKey(ip, identifier) { return `${ip}|${identifier}`; }
function loginBlocked(ip, identifier) {
  const now = Date.now();
  const entry = loginFailures.get(loginRateKey(ip, identifier));
  if (entry && entry.lockedUntil && entry.lockedUntil > now) return Math.ceil((entry.lockedUntil - now) / 1000);
  const ipEntry = loginFailures.get(`ip|${ip}`);
  if (ipEntry && ipEntry.lockedUntil && ipEntry.lockedUntil > now) return Math.ceil((ipEntry.lockedUntil - now) / 1000);
  return 0;
}
function loginRecordFailure(ip, identifier) {
  const now = Date.now();
  for (const key of [loginRateKey(ip, identifier), `ip|${ip}`]) {
    const max = key.startsWith('ip|') ? LOGIN_MAX_IP_ATTEMPTS : LOGIN_MAX_ATTEMPTS;
    let entry = loginFailures.get(key);
    if (!entry || now - entry.firstAt > LOGIN_WINDOW_MS) entry = { count: 0, firstAt: now, lockedUntil: 0 };
    entry.count += 1;
    if (entry.count >= max) entry.lockedUntil = now + LOGIN_LOCK_MS;
    loginFailures.set(key, entry);
  }
}
function loginClearFailures(ip, identifier) {
  loginFailures.delete(loginRateKey(ip, identifier));
  loginFailures.delete(`ip|${ip}`);
}

// ---------------------------------------------------------------------------
// Meta Ads — ligação OAuth com o Facebook (ver README.md, "Ligar o Meta").
// O cliente clica em "Conectar com o Facebook", faz login no Facebook e
// aprova as permissões; o WorkHub guarda o token de acesso ENCRIPTADO
// (AES-256-GCM) e nunca o devolve ao frontend. Sem META_APP_ID /
// META_APP_SECRET configurados, o botão mostra a mensagem de configuração
// e a ligação manual continua a funcionar como alternativa.
// Permissões pedidas (App Review necessário para uso real):
//   public_profile, pages_show_list, pages_read_engagement,
//   pages_manage_ads, pages_manage_metadata, ads_read, ads_management,
//   leads_retrieval, business_management.
// "Tempo real", com honestidade: os LEADS chegam em tempo real pelo webhook
// leadgen (segundos); os dados de anúncios (gasto, alcance, impressões) do
// Meta têm atraso próprio (minutos) — o relatório atualiza sozinho a cada
// 60 s e tem botão "Atualizar agora".
// ---------------------------------------------------------------------------
const META_GRAPH_VERSION = 'v22.0';
const META_SCOPES = [
  'public_profile', 'pages_show_list', 'pages_read_engagement',
  'pages_manage_ads', 'pages_manage_metadata', 'ads_read', 'ads_management',
  'leads_retrieval', 'business_management',
];
const META_OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
const META_INSIGHTS_MIN_INTERVAL_MS = 60 * 1000; // 60 s entre chamadas ao Meta
const oauthStates = new Map(); // state -> { companyId, kind?, createdAt }
const insightsCache = new Map(); // companyId -> { at, data }
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of oauthStates) if (now - v.createdAt > META_OAUTH_STATE_TTL_MS) oauthStates.delete(k);
}, 5 * 60 * 1000).unref();


// ---------------------------------------------------------------------------
// WhatsApp Business — ligação oficial (Cloud API) + caixa de entrada no CRM.
// O cliente liga o WhatsApp dele como liga o Facebook: clica em "Conectar
// com o WhatsApp", faz login no Facebook, escolhe a conta do WhatsApp
// Business (WABA) e o número; depois pede o código de verificação, que
// chega NUMA MENSAGEM DE WHATSAPP para o número (OTP via WhatsApp,
// code_method=WHATSAPP — nunca por SMS), e introduz o código no CRM.
// Depois de ligado, as mensagens novas chegam pelo webhook e a pessoa
// responde direto no CRM.
// Limites do Meta (honestos, e visíveis na interface):
//  - Janela de 24 h: a resposta livre só é possível nas 24 h a seguir à
//    última mensagem do cliente; fora da janela, só com mensagem de modelo
//    aprovada (template). No WhatsApp normal, no telemóvel, não há esta
//    regra — por isso o botão "Abrir no WhatsApp" (wa.me) fica sempre.
//  - Conversas antigas NÃO vêm: o Meta só entrega as mensagens novas,
//    depois da ligação. O histórico anterior fica só no telemóvel.
//  - Sem IA de atendimento nesta versão (decisão do João, 10 dez 2026).
// Permissões pedidas (App Review necessário para uso real):
//   whatsapp_business_management, whatsapp_business_messaging.
// ---------------------------------------------------------------------------
const WA_SCOPES = ['whatsapp_business_management', 'whatsapp_business_messaging'];
const WA_WINDOW_MS = 24 * 60 * 60 * 1000; // 24 h
const WA_TEMPLATE_LANGUAGE = 'pt_BR';


// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    ...(res._secHeaders || {}),
  });
  res.end(body);
}
function sendError(res, status, message) { sendJson(res, status, { ok: false, error: message }); }
function sendRateLimited(res, retryAfterSec) {
  res.writeHead(429, {
    'Content-Type': 'application/json; charset=utf-8',
    'Retry-After': String(retryAfterSec),
    ...(res._secHeaders || {}),
  });
  res.end(JSON.stringify({ ok: false, error: `Demasiadas tentativas. Tenta novamente dentro de ${Math.ceil(retryAfterSec / 60)} minutos.` }));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; if (data.length > 5 * 1024 * 1024) req.destroy(); });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { reject(new Error('JSON inválido')); }
    });
    req.on('error', reject);
  });
}

// Hash de código/PIN com scrypt: formato "salt:hash" (hex).
function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifySecret(secret, stored) {
  if (!stored || !String(secret)) return false;
  const parts = String(stored).split(':');
  if (parts.length !== 2) return false;
  const [salt, expected] = parts;
  const hash = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
function hashToken(token) { return crypto.createHash('sha256').update(token).digest('hex'); }

async function createSession(scope, companyId, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  await db.createSession({ token_hash: hashToken(token), scope, company_id: companyId || null, user_id: userId || null, expires_at: expiresAt });
  return { token, expiresAt };
}

// Normaliza telefone para comparação/dedupe: só dígitos, tira o 55 inicial
// (DDI do Brasil) quando houver DDI + DDD + número.
function normalizePhone(raw) {
  if (!raw) return '';
  const digits = String(raw).replace(/\D/g, '');
  if (digits.length >= 12 && digits.startsWith('55')) return digits.slice(2);
  return digits;
}
function cleanPhone(raw) { return String(raw || '').replace(/\D/g, ''); }

async function getSession(req) {
  const header = req.headers.authorization || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const session = await db.findSession(hashToken(m[1].trim()));
  if (!session) return null;
  if (new Date(session.expires_at) < new Date()) { await db.deleteSession(session.token_hash).catch(() => {}); return null; }
  return session;
}

// Devolve a empresa da sessão de cliente, ou null se suspensa/fechada/inexistente.
async function getActiveCompany(session) {
  if (!session || session.scope !== 'client' || !session.company_id) return null;
  const company = await db.get('companies', session.company_id);
  if (!company) return null;
  if (company.status === 'suspended' || company.status === 'closed') return null;
  return company;
}

// Autenticação: devolve { session } ou envia o erro e devolve null.
async function requireAuth(req, res, scope) {
  const session = await getSession(req);
  if (!session) { sendError(res, 401, 'Não autenticado. Faça login.'); return null; }
  if (scope === 'owner' && session.scope !== 'owner') { sendError(res, 403, 'Acesso restrito ao dono.'); return null; }
  if (scope === 'client') {
    if (session.scope !== 'client') { sendError(res, 403, 'Acesso restrito ao cliente.'); return null; }
    const company = await getActiveCompany(session);
    if (!company) { sendError(res, 403, 'Empresa suspensa, encerrada ou inexistente.'); return null; }
    session.company = company;
  }
  if (scope === 'internal') {
    if (session.scope !== 'internal') { sendError(res, 403, 'Acesso restrito a colaboradores da WorkLab.'); return null; }
    const user = await getActiveInternalUser(session);
    if (!user) { sendError(res, 403, 'Colaborador desativado ou inexistente.'); return null; }
    session.user = user;
  }
  return session;
}

// ---------------------------------------------------------------------------
// Etapa 01.2 — Colaboradores internos: departamentos, módulos e permissões.
// Permissão = "<módulo>:<operação>" (read/write). Lista FECHADA no servidor:
// qualquer permissão fora dela é rejeitada ao cadastrar/editar, por isso um
// colaborador não consegue inventar nem elevar as próprias permissões.
// Por padrão (sem permissões atribuídas), um colaborador NÃO tem financeiro,
// contratos, configurações administrativas nem clientes não atribuídos.
// ---------------------------------------------------------------------------
const DEPARTMENTS = [
  'Diretoria', 'Comercial', 'Marketing', 'Social Media', 'Design',
  'Produção Audiovisual', 'Tráfego Pago', 'Atendimento ao Cliente',
  'Administrativo', 'Financeiro', 'Inteligência Artificial',
];
const PERMISSION_MODULES = [
  ['crm', 'CRM'], ['comercial', 'Comercial'], ['clientes', 'Clientes'],
  ['projetos', 'Projetos'], ['tarefas', 'Tarefas'], ['financeiro', 'Financeiro'],
  ['contratos', 'Contratos'], ['meta_ads', 'Meta Ads'], ['whatsapp', 'WhatsApp'],
  ['relatorios', 'Relatórios'], ['ai_studio', 'WorkLab AI Studio'],
  ['configuracoes', 'Configurações administrativas'],
];
const PERMISSION_OPERATIONS = ['read', 'write'];
const ALL_PERMISSIONS = PERMISSION_MODULES.flatMap(([m]) => PERMISSION_OPERATIONS.map((op) => `${m}:${op}`));
// Papéis-modelo (M02): ponto de partida que o dono pode ajustar por pessoa.
// Nenhum papel-modelo inclui financeiro/contratos/configurações por padrão.
const ROLE_PRESETS = {
  colaborador: ['projetos:read', 'tarefas:read', 'tarefas:write'],
  comercial: ['crm:read', 'crm:write', 'comercial:read', 'comercial:write', 'clientes:read', 'projetos:read', 'tarefas:read', 'tarefas:write', 'whatsapp:read', 'relatorios:read'],
  marketing: ['crm:read', 'clientes:read', 'projetos:read', 'projetos:write', 'tarefas:read', 'tarefas:write', 'meta_ads:read', 'relatorios:read', 'ai_studio:read'],
  gestor: ['crm:read', 'crm:write', 'comercial:read', 'comercial:write', 'clientes:read', 'clientes:write', 'projetos:read', 'projetos:write', 'tarefas:read', 'tarefas:write', 'meta_ads:read', 'whatsapp:read', 'relatorios:read', 'relatorios:write', 'ai_studio:read'],
};
function normalizePermissions(input) {
  if (!Array.isArray(input)) return null;
  const out = [...new Set(input.map((x) => String(x).trim().toLowerCase()))];
  if (out.some((x) => !ALL_PERMISSIONS.includes(x))) return null;
  return out;
}
async function resolvePermissions(user) {
  const own = Array.isArray(user.permissions) ? user.permissions : [];
  if (own.length) return own.filter((x) => ALL_PERMISSIONS.includes(x));
  const roleName = String(user.role || '').trim().toLowerCase();
  if (roleName) {
    const role = await db.findOne('roles', { name: roleName }).catch(() => null);
    if (role && Array.isArray(role.permissions)) return role.permissions.filter((x) => ALL_PERMISSIONS.includes(x));
    if (ROLE_PRESETS[roleName]) return [...ROLE_PRESETS[roleName]];
  }
  return [];
}
async function getActiveInternalUser(session) {
  if (!session || session.scope !== 'internal' || !session.user_id) return null;
  const user = await db.get('internal_users', session.user_id).catch(() => null);
  if (!user || user.active === false) return null;
  user.effective_permissions = await resolvePermissions(user);
  return user;
}
function publicInternalUser(u) {
  if (!u) return null;
  const { password_hash, ...rest } = u;
  return { ...rest, permissions: Array.isArray(u.permissions) ? u.permissions : [], company_ids: Array.isArray(u.company_ids) ? u.company_ids : [] };
}
// Autorização interna: dono passa sempre; colaborador precisa da permissão
// exata (write implica read do mesmo módulo). Cliente nunca passa.
async function requireInternal(req, res, permission) {
  const session = await getSession(req);
  if (!session) { sendError(res, 401, 'Não autenticado. Faça login.'); return null; }
  if (session.scope === 'owner') { session.user = null; session.isOwner = true; return session; }
  if (session.scope !== 'internal') { sendError(res, 403, 'Acesso restrito à equipa interna da WorkLab.'); return null; }
  const user = await getActiveInternalUser(session);
  if (!user) { sendError(res, 403, 'Colaborador desativado ou inexistente.'); return null; }
  session.user = user;
  if (permission) {
    const perms = user.effective_permissions || [];
    const [mod, op] = permission.split(':');
    const ok = perms.includes(permission) || (op === 'read' && perms.includes(`${mod}:write`));
    if (!ok) { sendError(res, 403, `Sem permissão para ${mod} (${op}). Peça ao proprietário.`); return null; }
  }
  return session;
}
// Clientes vinculados: lista vazia = nenhum cliente atribuído (sem acesso a
// dados de clientes). O dono vê todos.
function internalCanSeeCompany(session, companyId) {
  if (session.isOwner) return true;
  const ids = (session.user && Array.isArray(session.user.company_ids)) ? session.user.company_ids : [];
  return Boolean(companyId) && ids.includes(companyId);
}
async function revokeInternalSessions(userId) {
  const sessions = await db.list('sessions', { user_id: userId }).catch(() => []);
  for (const s of sessions) await db.deleteSession(s.token_hash).catch(() => {});
  return sessions.length;
}
async function validateInternalUserInput(body, existingId) {
  const out = {};
  if (body.name !== undefined) { out.name = String(body.name || '').trim(); if (!out.name) return { error: 'name é obrigatório.' }; }
  if (body.email !== undefined) {
    out.email = String(body.email || '').trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(out.email)) return { error: 'email inválido.' };
    const all = await db.list('internal_users');
    if (all.some((u) => u.id !== existingId && String(u.email || '').toLowerCase() === out.email)) return { error: 'Já existe um colaborador com esse email.' };
  }
  if (body.department !== undefined) {
    out.department = body.department ? String(body.department) : null;
    if (out.department) {
      const canon = DEPARTMENTS.find((d) => d.toLowerCase() === out.department.toLowerCase());
      if (!canon) {
        // Departamento criado pelo dono na 01.3 também é válido.
        const custom = (await db.list('departments').catch(() => [])).find((d) => String(d.name).toLowerCase() === out.department.toLowerCase() && d.active !== false);
        if (!custom) return { error: 'department inválido.' };
        out.department = custom.name; out.department_id = custom.id;
      } else out.department = canon;
    }
  }
  if (body.role !== undefined) out.role = body.role ? String(body.role).trim().toLowerCase() : null;
  if (body.permissions !== undefined) {
    const perms = normalizePermissions(body.permissions);
    if (!perms) return { error: 'permissions inválidas (módulo:read/write da lista fechada).' };
    out.permissions = perms;
  }
  if (body.company_ids !== undefined) {
    if (!Array.isArray(body.company_ids)) return { error: 'company_ids tem de ser uma lista.' };
    const companies = await db.list('companies');
    const valid = new Set(companies.map((c) => c.id));
    const ids = [...new Set(body.company_ids.map(String))];
    if (ids.some((id) => !valid.has(id))) return { error: 'company_ids contém empresa inexistente.' };
    out.company_ids = ids;
  }
  if (body.active !== undefined) out.active = Boolean(body.active);
  return { patch: out };
}

// ---------------------------------------------------------------------------
// Etapa 01.3 — Departamentos, Projetos e Central de Tarefas.
// Estrutura operacional da WorkLab, preparada para colaboradores humanos e
// futuros agentes (assignee_type/creator_type human|ai_agent|owner), SEM
// agentes fictícios: atribuir a agente de IA é rejeitado nesta etapa.
// Tarefa interna vinculada a cliente continua visibility='internal' e nunca
// aparece no CRM do cliente. Fuso de referência: America/Sao_Paulo.
// ---------------------------------------------------------------------------
const OPS_TIMEZONE = 'America/Sao_Paulo';
const PROJECT_STATUSES = ['planejado', 'em_andamento', 'pausado', 'em_revisao', 'concluido', 'cancelado'];
const PROJECT_STATUS_LABELS = { planejado: 'Planejado', em_andamento: 'Em andamento', pausado: 'Pausado', em_revisao: 'Em revisão', concluido: 'Concluído', cancelado: 'Cancelado' };
const TASK_STATUSES = ['pendente', 'planejada', 'em_andamento', 'aguardando_informacoes', 'aguardando_execucao_humana', 'em_revisao', 'aguardando_aprovacao', 'aprovada', 'concluida', 'cancelada'];
const TASK_STATUS_LABELS = { pendente: 'Pendente', planejada: 'Planejada', em_andamento: 'Em andamento', aguardando_informacoes: 'Aguardando informações', aguardando_execucao_humana: 'Aguardando execução humana', em_revisao: 'Em revisão', aguardando_aprovacao: 'Aguardando aprovação', aprovada: 'Aprovada', concluida: 'Concluída', cancelada: 'Cancelada' };
const OPS_PRIORITIES = ['baixa', 'normal', 'alta', 'urgente'];
const LEGACY_PROJECT_STATUS = { active: 'em_andamento', todo: 'planejado', doing: 'em_andamento', review: 'em_revisao', done: 'concluido', paused: 'pausado', cancelled: 'cancelado', canceled: 'cancelado' };
const LEGACY_TASK_STATUS = { todo: 'pendente', doing: 'em_andamento', review: 'em_revisao', done: 'concluida', active: 'em_andamento' };
const LEGACY_PRIORITY = { low: 'baixa', medium: 'normal', high: 'alta', urgent: 'urgente' };
const DEFAULT_DEPARTMENTS = [
  ['Diretoria', 'Estratégia, prioridades e decisões da agência.'],
  ['Comercial', 'Prospecção, propostas, follow-ups e fechamento.'],
  ['Marketing', 'Posicionamento, campanhas e crescimento da WorkLab.'],
  ['Social Media', 'Calendário editorial, publicação e comunidade.'],
  ['Design', 'Artes, criativos e identidade visual.'],
  ['Produção Audiovisual', 'Roteiro, gravação e edição de vídeo.'],
  ['Tráfego Pago', 'Meta Ads, Google Ads, otimização e relatórios.'],
  ['Atendimento ao Cliente', 'Demandas, suporte e acompanhamento dos clientes.'],
  ['Administrativo', 'Rotinas administrativas e organização interna.'],
  ['Financeiro', 'Mensalidades, contratos e controlo financeiro.'],
  ['Inteligência Artificial', 'WorkLab AI Studio e automações (fundação na 01.5).'],
];
const DEFAULT_TEMPLATES = [
  ['Onboarding de novo cliente', 'project', ['Confirmar assinatura do contrato', 'Confirmar pagamento', 'Solicitar informações do negócio', 'Solicitar acessos', 'Realizar briefing', 'Desenvolver planejamento estratégico', 'Criar materiais iniciais', 'Configurar campanhas', 'Validar funcionamento', 'Iniciar acompanhamento']],
  ['Gestão de tráfego pago', 'project', ['Analisar campanhas', 'Conferir orçamento', 'Avaliar CPL, CPA, CTR e CPM', 'Verificar qualidade dos leads', 'Identificar necessidade de novos criativos', 'Registrar otimizações', 'Preparar relatório']],
  ['Produção de conteúdo', 'project', ['Pesquisar referências', 'Desenvolver ideia', 'Criar copy', 'Desenvolver roteiro', 'Gravar conteúdo', 'Criar arte ou editar vídeo', 'Revisar', 'Aprovar', 'Publicar', 'Analisar desempenho']],
];
function normProjectStatus(v, fallback) { const x = String(v || '').trim().toLowerCase(); if (PROJECT_STATUSES.includes(x)) return x; if (LEGACY_PROJECT_STATUS[x]) return LEGACY_PROJECT_STATUS[x]; return fallback || null; }
function normTaskStatus(v, fallback) { const x = String(v || '').trim().toLowerCase(); if (TASK_STATUSES.includes(x)) return x; if (LEGACY_TASK_STATUS[x]) return LEGACY_TASK_STATUS[x]; return fallback || null; }
function normPriority(v, fallback) { const x = String(v || '').trim().toLowerCase(); if (OPS_PRIORITIES.includes(x)) return x; if (LEGACY_PRIORITY[x]) return LEGACY_PRIORITY[x]; return fallback || null; }
function spDateKey(date) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: OPS_TIMEZONE, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(date || new Date());
  const o = {}; for (const p of parts) o[p.type] = p.value;
  return `${o.year}-${o.month}-${o.day}`;
}
function addDaysKey(key, days) { const d = new Date(key + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + days); return d.toISOString().slice(0, 10); }
function taskDueKey(t) {
  if (t.due_at) { const d = new Date(t.due_at); if (!isNaN(d)) return spDateKey(d); }
  if (t.due_date) return String(t.due_date).slice(0, 10);
  return null;
}
function decorateTask(t) {
  const status = normTaskStatus(t.status, 'pendente');
  const due = taskDueKey(t);
  const today = spDateKey();
  const open = !['concluida', 'cancelada'].includes(status);
  const overdue = Boolean(open && due && due < today);
  return { ...t, status, status_label: TASK_STATUS_LABELS[status], priority: normPriority(t.priority, 'normal'),
    tags: Array.isArray(t.tags) ? t.tags : [], participant_ids: Array.isArray(t.participant_ids) ? t.participant_ids : [],
    due_key: due, is_overdue: overdue,
    overdue_days: overdue ? Math.round((new Date(today + 'T12:00:00Z') - new Date(due + 'T12:00:00Z')) / 86400000) : 0,
    timezone: OPS_TIMEZONE };
}
function projectProgress(tasks) {
  const relevant = tasks.filter((t) => normTaskStatus(t.status) !== 'cancelada');
  const done = relevant.filter((t) => normTaskStatus(t.status) === 'concluida').length;
  return { progress_percent: relevant.length ? Math.round((done / relevant.length) * 100) : 0,
    progress_done: done, progress_total: relevant.length,
    progress_criteria: 'Tarefas concluídas / tarefas não canceladas vinculadas ao projeto.' };
}
async function decorateProject(p, allTasks) {
  const tasks = (allTasks || await db.list('tasks', { project_id: p.id })).filter((t) => !t.archived_at);
  const status = normProjectStatus(p.status, 'planejado');
  return { ...p, status, status_label: PROJECT_STATUS_LABELS[status], priority: normPriority(p.priority, 'normal'),
    member_ids: Array.isArray(p.member_ids) ? p.member_ids : [], ...projectProgress(tasks) };
}
let opsSeedPromise = null;
async function ensureOpsSeed() {
  if (opsSeedPromise) return opsSeedPromise;
  opsSeedPromise = (async () => {
    const depts = await db.list('departments').catch(() => []);
    const names = new Set(depts.map((d) => String(d.name || '').toLowerCase()));
    for (let i = 0; i < DEFAULT_DEPARTMENTS.length; i++) {
      const [name, description] = DEFAULT_DEPARTMENTS[i];
      if (!names.has(name.toLowerCase())) {
        await db.insert('departments', { name, description, sort_order: i + 1, active: true }).catch(() => {});
      }
    }
    const templates = await db.list('task_templates').catch(() => []);
    const tnames = new Set(templates.map((t) => String(t.name || '').toLowerCase()));
    for (const [name, kind, items] of DEFAULT_TEMPLATES) {
      if (!tnames.has(name.toLowerCase())) {
        await db.insert('task_templates', { name, kind, items: items.map((title) => ({ title })), active: true, description: 'Modelo editável pelo proprietário. Só cria demandas quando aplicado explicitamente.' }).catch(() => {});
      }
    }
  })().catch((e) => { opsSeedPromise = null; throw e; });
  return opsSeedPromise;
}

// ---------------------------------------------------------------------------
// Etapa 01.5 — Estrutura inicial do WorkLab AI Studio (fundação).
// Mesma plataforma/base/autenticação do WorkHub. Os 13 agentes do
// planeamento original nascem DESATIVADOS (aguardando configuração): sem
// chamadas de IA, sem execuções, reuniões ou automações reais nesta etapa.
// A configuração operacional e a primeira equipa (5 agentes) são a Etapa 02,
// com aprovação humana obrigatória para publicar/enviar/alterar campanhas.
// ---------------------------------------------------------------------------
const AI_STUDIO_SECTIONS = [
  ['visao-geral', 'Visão geral', 'fundacao', 'Resumo real da fundação: agentes planeados, estado de configuração e próximos passos da Etapa 02.'],
  ['agentes', 'Central de agentes', 'fundacao', 'Os 13 especialistas planeados, todos desativados/aguardando configuração.'],
  ['reunioes', 'Sala de reuniões', 'em_breve', 'Reuniões entre agentes com objetivo, participantes e plano de ação. Depende da Etapa 02.'],
  ['memoria', 'Memória compartilhada', 'em_breve', 'Base de conhecimento da WorkLab, sem misturar dados confidenciais de clientes. Depende da Etapa 02.'],
  ['aprovacoes', 'Central de aprovações', 'em_breve', 'Entregas dos agentes aguardando aprovação humana. Nenhuma entrega existe nesta etapa.'],
  ['historico', 'Histórico de atividades', 'em_breve', 'Execuções, decisões e resultados verificáveis dos agentes. Sem execuções nesta etapa.'],
  ['automacoes', 'Automações', 'em_breve', 'Rotinas programadas no backend (America/Sao_Paulo), com limites e registo. Depende da Etapa 02.'],
  ['consumo', 'Consumo e custos', 'nao_configurado', 'Tokens, chamadas e custo por agente/dia/mês, com orçamento de referência de R$ 100/mês. Sem provedor ligado.'],
  ['configuracoes', 'Configurações de inteligência artificial', 'nao_configurado', 'Provedor (preferência inicial: OpenAI, arquitetura independente de provedor), modelo, chaves no backend e limites. Configuração na Etapa 02.'],
];
const AI_AGENTS = [
  ['diretor-estrategico', 'Diretor Estratégico', 'Estratégia e coordenação', 'Diretoria',
   'Coordena a equipa de agentes, define prioridades e consolida análises em planos de ação.',
   ['Interpretar objetivos do proprietário', 'Delegar tarefas aos especialistas', 'Conduzir reuniões e consolidar decisões', 'Identificar oportunidades e riscos'],
   'Supervisionado — recomenda e delega; decisões relevantes exigem aprovação humana',
   ['tarefas:read', 'tarefas:write', 'projetos:read', 'relatorios:read'],
   ['Base de conhecimento WorkLab', 'Central de Tarefas'], true],
  ['pesquisador-tendencias', 'Pesquisador de Tendências', 'Pesquisa de mercado e referências', 'Marketing',
   'Pesquisa tendências, referências, hooks e formatos, sem inventar fontes nem métricas.',
   ['Levantar tendências do nicho', 'Recolher referências verificáveis', 'Sugerir hooks e formatos'],
   'Supervisionado — entrega pesquisa para revisão humana',
   ['relatorios:read', 'tarefas:write'],
   ['Fontes públicas autorizadas', 'Banco de ideias'], true],
  ['analista-instagram', 'Analista de Instagram', 'Análise de desempenho social', 'Social Media',
   'Analisa alcance, engajamento, partilhas e guardados e recomenda melhorias com base em dados reais.',
   ['Comparar formatos e períodos', 'Identificar padrões dos melhores posts', 'Recomendar ajustes de conteúdo'],
   'Consultivo — nunca publica sem aprovação humana',
   ['relatorios:read'],
   ['Instagram (API oficial, com autorização) ou importação manual'], true],
  ['analista-concorrencia', 'Analista de Concorrência', 'Inteligência competitiva', 'Marketing',
   'Acompanha concorrentes, posicionamento e formatos públicos para encontrar diferenciação.',
   ['Mapear concorrentes', 'Comparar posicionamento e conteúdo público', 'Sugerir diferenciação'],
   'Consultivo — respeita limites de dados públicos/APIs',
   ['relatorios:read'],
   ['Fontes públicas autorizadas'], false],
  ['estrategista-conteudo', 'Estrategista de Conteúdo', 'Estratégia editorial', 'Social Media',
   'Define linhas editoriais e planos de Reels, carrosséis e Stories por objetivo.',
   ['Planear linhas editoriais', 'Montar calendário de conteúdo', 'Equilibrar conteúdo educativo, autoridade e comercial'],
   'Supervisionado — plano sujeito a aprovação humana',
   ['tarefas:write', 'projetos:read'],
   ['Calendário editorial', 'Banco de ideias'], true],
  ['copywriter', 'Copywriter', 'Copy e roteiros', 'Marketing',
   'Escreve legendas, hooks, roteiros, textos de carrossel e anúncios no tom da WorkLab.',
   ['Escrever legendas e CTAs', 'Criar roteiros e hooks', 'Rever textos de anúncios'],
   'Supervisionado — nenhum texto é publicado sem aprovação humana',
   ['tarefas:write'],
   ['Base de conhecimento WorkLab'], true],
  ['diretor-criativo', 'Diretor Criativo', 'Direção visual', 'Design',
   'Define conceitos criativos e briefings visuais e revê a consistência da marca.',
   ['Criar conceitos e briefings', 'Orientar designer e editor', 'Rever peças antes da aprovação'],
   'Supervisionado — aprovação final humana',
   ['tarefas:write', 'projetos:read'],
   ['Central de criativos'], false],
  ['designer', 'Designer', 'Design e artes', 'Design',
   'Prepara conceitos de artes, carrosséis, capas e criativos, sem afirmar produção que não aconteceu.',
   ['Conceitos de artes e carrosséis', 'Capas de Reels e Stories', 'Prompts/briefings de imagem'],
   'Supervisionado — peças sujeitas a revisão humana',
   ['tarefas:write'],
   ['Ferramentas de imagem (a definir na Etapa 02)'], false],
  ['editor-video', 'Editor de Vídeo', 'Edição audiovisual', 'Produção Audiovisual',
   'Planeia cortes, legendas, ritmo e versões; edição automática depende de ferramentas reais de vídeo.',
   ['Planos de edição', 'Briefings de corte e legenda', 'Versões por formato'],
   'Supervisionado — entrega sujeita a revisão humana',
   ['tarefas:write'],
   ['Processamento de vídeo (a definir)'], false],
  ['social-media', 'Social Media', 'Gestão de publicação', 'Social Media',
   'Organiza calendário, produção e aprovações; publicação só com aprovação humana.',
   ['Organizar calendário editorial', 'Acompanhar produção e pendências', 'Preparar publicações para aprovação'],
   'Supervisionado — nunca publica sem aprovação humana',
   ['tarefas:read', 'tarefas:write'],
   ['Instagram (API oficial, com autorização)'], false],
  ['gestor-trafego-pago', 'Gestor de Tráfego Pago', 'Meta Ads e Google Ads', 'Tráfego Pago',
   'Analisa indicadores e recomenda otimizações; alterações de campanha/orçamento exigem aprovação explícita.',
   ['Analisar CPL, CPA, CTR e CPM', 'Detetar campanhas abaixo do esperado', 'Recomendar testes de criativo e orçamento'],
   'Consultivo — nunca altera campanhas nem investimentos sem aprovação humana',
   ['meta_ads:read', 'relatorios:read'],
   ['Meta Marketing API (leitura)', 'Google Ads API (leitura)'], false],
  ['analista-comercial', 'Analista Comercial', 'Análise comercial e follow-up', 'Comercial',
   'Analisa leads e funil e sugere follow-ups; nunca negocia preços, descontos ou contratos.',
   ['Identificar leads sem atendimento', 'Sugerir follow-ups e próximos passos', 'Relatórios comerciais'],
   'Consultivo — nunca negoceia nem fecha contratos',
   ['crm:read', 'comercial:read', 'relatorios:read'],
   ['CRM WorkHub (clientes autorizados)'], false],
  ['coordenador-operacoes', 'Coordenador de Operações', 'Operação e prazos', 'Administrativo',
   'Acompanha tarefas atrasadas, projetos e gargalos e organiza a rotina do proprietário.',
   ['Detetar atrasos e gargalos', 'Sugerir distribuição de tarefas', 'Resumos operacionais diários'],
   'Supervisionado — redistribuições relevantes com aprovação humana',
   ['tarefas:read', 'tarefas:write', 'projetos:read'],
   ['Central de Tarefas', 'Minha Rotina'], false],
];
let aiSeedPromise = null;
async function ensureAiStudioSeed() {
  if (aiSeedPromise) return aiSeedPromise;
  aiSeedPromise = (async () => {
    const existing = await db.list('ai_agents').catch(() => []);
    const slugs = new Set(existing.map((a) => a.slug));
    for (let i = 0; i < AI_AGENTS.length; i++) {
      const [slug, name, specialty, department, description, responsibilities, autonomy, perms, integrations] = AI_AGENTS[i];
      if (!slugs.has(slug)) {
        await db.insert('ai_agents', { slug, name, specialty, department, description,
          responsibilities, status: 'aguardando_configuracao', autonomy_level: autonomy,
          planned_permissions: perms, required_integrations: integrations,
          instructions: null, provider: null, model: null, sort_order: i + 1 }).catch(() => {});
      }
    }
  })().catch((e) => { aiSeedPromise = null; throw e; });
  return aiSeedPromise;
}
function publicAiAgent(a) {
  const catalog = AI_AGENTS.find((x) => x[0] === a.slug);
  return { id: a.id, slug: a.slug, name: a.name, specialty: a.specialty, department: a.department,
    description: a.description, responsibilities: Array.isArray(a.responsibilities) ? a.responsibilities : [],
    status: a.status || 'aguardando_configuracao',
    status_label: 'Desativado — aguardando configuração (Etapa 02)',
    active: false, autonomy_level: a.autonomy_level,
    planned_permissions: Array.isArray(a.planned_permissions) ? a.planned_permissions : [],
    required_integrations: Array.isArray(a.required_integrations) ? a.required_integrations : [],
    first_team: Boolean(catalog && catalog[9]), sort_order: a.sort_order,
    provider: a.provider || null, model: a.model || null };
}
function aiStudioOverview() {
  return { status: 'fundacao', etapa: '01.5',
    message: 'WorkLab AI Studio: estrutura inicial pronta. Nenhum agente ativo, nenhuma chamada de IA nesta etapa.',
    sections: AI_STUDIO_SECTIONS.map(([key, label, status, description]) => ({ key, label, status,
      status_label: status === 'fundacao' ? 'Fundação' : (status === 'em_breve' ? 'Em breve' : 'Não configurado'), description })),
    agents_total: AI_AGENTS.length, agents_active: 0,
    agents_awaiting_configuration: AI_AGENTS.length,
    first_team: AI_AGENTS.filter((a) => a[9]).map((a) => a[1]),
    provider: { preferred: 'OpenAI', configured: false, provider_independent: true,
      note: 'Sem chaves, contratos nem chamadas pagas nesta etapa. Chaves futuras só no backend.' },
    budget: { monthly_reference_cents: 10000, monthly_reference_brl: 100, spent_cents: 0,
      note: 'Orçamento de referência a rever antes da Etapa 02; limites reais de execução serão aplicados na ativação.' },
    autonomy_rules: [
      'Nenhum agente publica conteúdo, envia mensagens externas, altera campanhas ou investimentos sem aprovação humana.',
      'Nenhum agente amplia as próprias permissões, altera instruções de segurança ou acede a empresas não autorizadas.',
      'Agentes nunca fazem pagamentos, negoceiam contratos, oferecem descontos ou apagam dados importantes.',
    ] };
}

function actorOf(session) {
  return session.isOwner ? { id: 'owner', type: 'owner', label: 'Proprietário' }
    : { id: session.user.id, type: 'human', label: session.user.name || session.user.email };
}
async function opsHistory(session, action, taskId, projectId, details) {
  const a = actorOf(session);
  await db.insert('task_history', { task_id: taskId || null, project_id: projectId || null, actor_id: a.id, actor_type: a.type, action, details: details || {} }).catch(() => {});
  await db.audit(session.isOwner ? 'owner' : 'internal:' + a.id, action, null, { task_id: taskId || null, project_id: projectId || null, ...(details || {}) }).catch(() => {});
}
async function notifyUser(userId, kind, title, taskId, projectId, opts) {
  opts = opts || {};
  if (!userId) return null;
  if (opts.skip_actor && opts.actor_id && opts.actor_id === userId) return null;
  if (opts.dedupe_key) {
    const existing = await db.list('internal_notifications', { user_id: userId }).catch(() => []);
    if (existing.some((n) => n.dedupe_key === opts.dedupe_key)) return null;
  }
  try {
    return await db.insert('internal_notifications', { user_id: userId, kind, title, body: opts.body || null,
      task_id: taskId || null, project_id: projectId || null,
      entity_type: opts.entity_type || (taskId ? 'task' : (projectId ? 'project' : null)),
      entity_id: opts.entity_id || taskId || projectId || null,
      company_id: opts.company_id || null, dedupe_key: opts.dedupe_key || null,
      actor_id: opts.actor_id || null, actor_type: opts.actor_type || null });
  } catch (e) { return null; } // índice único de dedupe (Postgres/concorrência)
}
async function notifyMany(userIds, kind, title, taskId, projectId, opts) {
  for (const id of [...new Set((userIds || []).filter(Boolean))]) await notifyUser(id, kind, title, taskId, projectId, opts);
}
async function resolveDepartment(input) {
  // Aceita department_id ou nome (legado 01.2, case-insensitive).
  if (!input) return { department_id: null, department: null };
  const depts = await db.list('departments');
  const found = depts.find((d) => d.id === input) || depts.find((d) => String(d.name).toLowerCase() === String(input).toLowerCase());
  if (!found) return { error: 'Departamento inexistente.' };
  if (found.active === false || found.archived_at) return { error: 'Departamento desativado/arquivado.' };
  return { department_id: found.id, department: found.name };
}
async function validInternalUserId(id) {
  if (!id) return true;
  const u = await db.get('internal_users', id).catch(() => null);
  return Boolean(u && u.active !== false);
}
function userDepartmentNames(session) {
  return session.user && session.user.department ? [String(session.user.department).toLowerCase()] : [];
}
async function canSeeProject(session, p) {
  if (!p || p.archived_at) return false;
  if (session.isOwner) return true;
  const uid = session.user.id;
  const members = Array.isArray(p.member_ids) ? p.member_ids : [];
  if (p.responsible_id === uid || members.includes(uid) || p.created_by === uid) return true;
  if (p.company_id && !internalCanSeeCompany(session, p.company_id)) return false;
  if (p.department && userDepartmentNames(session).includes(String(p.department).toLowerCase())) return true;
  if (session.user.department_id && p.department_id === session.user.department_id) return true;
  // Projeto legado/sem restrição (sem departamento, membros nem responsável):
  // visível à equipa com permissão de projetos (compatibilidade 01.2).
  if (!p.department_id && !p.department && !members.length && !p.responsible_id) return true;
  // Projeto de cliente vinculado, sem restrição adicional de equipa.
  if (p.company_id && internalCanSeeCompany(session, p.company_id) && !members.length && !p.responsible_id) return true;
  return false;
}
async function canSeeTask(session, t, projectCache) {
  if (!t || t.archived_at) return false;
  if ((t.visibility || 'internal') !== 'internal' && !session.isOwner && t.company_id && !internalCanSeeCompany(session, t.company_id)) return false;
  if (session.isOwner) return true;
  const uid = session.user.id;
  const parts = Array.isArray(t.participant_ids) ? t.participant_ids : [];
  if (t.assignee_id === uid || t.creator_id === uid || t.approver_id === uid || parts.includes(uid)) return true;
  if (t.company_id && !internalCanSeeCompany(session, t.company_id)) return false;
  if (t.department && userDepartmentNames(session).includes(String(t.department).toLowerCase())) return true;
  if (session.user.department_id && t.department_id === session.user.department_id) return true;
  if (t.project_id) {
    let p = projectCache && projectCache.get(t.project_id);
    if (p === undefined) { p = await db.get('projects', t.project_id).catch(() => null); if (projectCache) projectCache.set(t.project_id, p); }
    if (p) {
      if (p.company_id && !internalCanSeeCompany(session, p.company_id)) return false;
      if (await canSeeProject(session, p)) return true;
    }
  }
  // Tarefa sem restrição de equipa/departamento/projeto: visível a quem tem
  // permissão de tarefas (o endpoint já exigiu a permissão).
  if (!t.department_id && !t.department && !t.project_id && !parts.length && !t.assignee_id) return true;
  return false;
}
async function validateTaskInput(session, body, existing) {
  const out = {};
  const cur = existing || {};
  if (body.title !== undefined) { out.title = String(body.title || '').trim(); if (!out.title) return { error: 'title é obrigatório.' }; }
  for (const f of ['description', 'result', 'due_time']) if (body[f] !== undefined) out[f] = body[f] ? String(body[f]) : null;
  if (body.status !== undefined) { const st = normTaskStatus(body.status); if (!st) return { error: 'status inválido. Use: ' + TASK_STATUSES.join(', ') }; out.status = st; }
  if (body.priority !== undefined) { const pr = normPriority(body.priority); if (!pr) return { error: 'priority inválida. Use: ' + OPS_PRIORITIES.join(', ') }; out.priority = pr; }
  if (body.department_id !== undefined || body.department !== undefined) {
    const d = await resolveDepartment(body.department_id || body.department || null);
    if (d.error) return d; out.department_id = d.department_id; out.department = d.department;
  }
  if (body.company_id !== undefined) {
    out.company_id = body.company_id || null;
    if (out.company_id) {
      const c = await db.get('companies', out.company_id).catch(() => null);
      if (!c) return { error: 'Cliente vinculado inexistente.' };
      if (!session.isOwner && !internalCanSeeCompany(session, out.company_id)) return { error: 'Cliente não atribuído a este colaborador.', status: 403 };
    }
  }
  if (body.project_id !== undefined) {
    out.project_id = body.project_id || null;
    if (out.project_id) {
      const p = await db.get('projects', out.project_id).catch(() => null);
      if (!p || !(await canSeeProject(session, p))) return { error: 'Projeto não encontrado.', status: 404 };
      if (body.company_id === undefined && p.company_id) out.company_id = p.company_id;
    }
  }
  if (body.parent_task_id !== undefined) {
    out.parent_task_id = body.parent_task_id || null;
    if (out.parent_task_id) {
      if (existing && out.parent_task_id === existing.id) return { error: 'Uma tarefa não pode ser subtarefa de si própria.' };
      const parent = await db.get('tasks', out.parent_task_id).catch(() => null);
      if (!parent || !(await canSeeTask(session, parent))) return { error: 'Tarefa principal não encontrada.', status: 404 };
    }
  }
  const assigneeType = body.assignee_type !== undefined ? String(body.assignee_type) : (cur.assignee_type || 'human');
  if (!['human', 'ai_agent'].includes(assigneeType)) return { error: 'assignee_type inválido (human|ai_agent).' };
  if (assigneeType === 'ai_agent') return { error: 'Agentes de IA ainda não executam tarefas (Etapa 02). Atribua a um colaborador humano.', status: 400 };
  out.assignee_type = 'human';
  if (body.assignee_id !== undefined) {
    out.assignee_id = body.assignee_id || null;
    if (out.assignee_id && !(await validInternalUserId(out.assignee_id))) return { error: 'Responsável inexistente ou desativado.' };
  }
  if (body.approver_id !== undefined) {
    out.approver_id = body.approver_id || null;
    if (out.approver_id && out.approver_id !== 'owner' && !(await validInternalUserId(out.approver_id))) return { error: 'Aprovador inexistente ou desativado.' };
  }
  if (body.participant_ids !== undefined) {
    if (!Array.isArray(body.participant_ids)) return { error: 'participant_ids tem de ser uma lista.' };
    out.participant_ids = [...new Set(body.participant_ids.map(String))];
    for (const id of out.participant_ids) if (!(await validInternalUserId(id))) return { error: 'Participante inexistente ou desativado.' };
  }
  if (body.tags !== undefined) {
    if (!Array.isArray(body.tags)) return { error: 'tags tem de ser uma lista.' };
    out.tags = [...new Set(body.tags.map((x) => String(x).trim()).filter(Boolean))].slice(0, 20);
  }
  for (const f of ['start_date', 'due_date', 'due_at']) {
    if (body[f] !== undefined) {
      out[f] = body[f] || null;
      if (out[f] && isNaN(new Date(out[f]))) return { error: f + ' inválida.' };
    }
  }
  if (body.requires_approval !== undefined) out.requires_approval = Boolean(body.requires_approval);
  return { patch: out };
}
async function dependencyBlockers(taskId) {
  const deps = await db.list('task_dependencies', { task_id: taskId });
  const blockers = [];
  for (const d of deps) {
    const dep = await db.get('tasks', d.depends_on_task_id).catch(() => null);
    if (dep && !['concluida', 'aprovada'].includes(normTaskStatus(dep.status))) blockers.push(dep);
  }
  return blockers;
}
async function wouldCreateCycle(taskId, dependsOnId) {
  const seen = new Set(); const stack = [dependsOnId];
  while (stack.length) {
    const cur = stack.pop();
    if (cur === taskId) return true;
    if (seen.has(cur)) continue; seen.add(cur);
    const deps = await db.list('task_dependencies', { task_id: cur });
    for (const d of deps) stack.push(d.depends_on_task_id);
  }
  return false;
}
function recurrenceMatches(rec, key) {
  const d = new Date(key + 'T12:00:00Z');
  const interval = Math.max(1, Number(rec.interval_count) || 1);
  const start = rec.start_date ? String(rec.start_date).slice(0, 10) : key;
  if (key < start) return false;
  if (rec.end_date && key > String(rec.end_date).slice(0, 10)) return false;
  const daysSince = Math.round((new Date(key + 'T12:00:00Z') - new Date(start + 'T12:00:00Z')) / 86400000);
  if (rec.frequency === 'daily') return daysSince % interval === 0;
  if (rec.frequency === 'weekdays') { const wd = d.getUTCDay(); return wd >= 1 && wd <= 5; }
  if (rec.frequency === 'weekly') {
    const weekdays = Array.isArray(rec.weekdays) && rec.weekdays.length ? rec.weekdays.map(Number) : [new Date(start + 'T12:00:00Z').getUTCDay()];
    return weekdays.includes(d.getUTCDay()) && Math.floor(daysSince / 7) % interval === 0;
  }
  if (rec.frequency === 'monthly') {
    const dom = Number(rec.day_of_month) || Number(start.slice(8, 10));
    const months = (Number(key.slice(0, 4)) - Number(start.slice(0, 4))) * 12 + (Number(key.slice(5, 7)) - Number(start.slice(5, 7)));
    return Number(key.slice(8, 10)) === dom && months % interval === 0;
  }
  if (rec.frequency === 'custom') return daysSince % interval === 0;
  return false;
}
async function generateRecurrences(upToKey) {
  await ensureOpsSeed();
  const today = upToKey || spDateKey();
  const recs = (await db.list('task_recurrences').catch(() => [])).filter((r) => r.active !== false);
  let created = 0;
  for (const rec of recs) {
    // Janela de recuperação limitada (31 dias) para não gerar histórico infinito.
    let key = rec.last_generated_key ? addDaysKey(rec.last_generated_key, 1) : (rec.start_date ? String(rec.start_date).slice(0, 10) : today);
    if (key < addDaysKey(today, -31)) key = addDaysKey(today, -31);
    let last = rec.last_generated_key || null;
    for (let guard = 0; key <= today && guard < 62; guard++, key = addDaysKey(key, 1)) {
      if (recurrenceMatches(rec, key)) {
        const existing = (await db.list('tasks', { recurrence_id: rec.id })).some((t) => t.occurrence_key === key);
        if (!existing) {
          try {
            const task = await db.insert('tasks', {
              title: rec.title, description: rec.description || null, status: 'pendente',
              priority: normPriority(rec.priority, 'normal'), department_id: rec.department_id || null,
              project_id: rec.project_id || null, company_id: rec.company_id || null,
              assignee_id: rec.assignee_id || null, assignee_type: 'human',
              due_date: key, due_time: rec.time_of_day || null,
              tags: Array.isArray(rec.tags) ? rec.tags : [], requires_approval: Boolean(rec.requires_approval),
              visibility: 'internal', recurrence_id: rec.id, occurrence_key: key,
              creator_id: rec.created_by || null, creator_type: 'system', version: 1,
            });
            created++;
            await notifyUser(rec.assignee_id, 'tarefa_recorrente', 'Nova tarefa recorrente: ' + rec.title, task.id, rec.project_id);
          } catch (e) { /* índice único: ocorrência já gerada (reinício/concorrência) */ }
        }
      }
      last = key;
    }
    let next = null;
    for (let i = 1; i <= 370; i++) { const k = addDaysKey(today, i); if (recurrenceMatches(rec, k)) { next = k; break; } }
    await db.update('task_recurrences', rec.id, { last_generated_key: last, next_run_at: next, updated_at: new Date().toISOString() }).catch(() => {});
  }
  return created;
}
function paginate(items, q) {
  const page = Math.max(1, Number(q.get('page')) || 1);
  const limit = Math.min(200, Math.max(1, Number(q.get('limit')) || 100));
  return { items: items.slice((page - 1) * limit, page * limit), page, limit, total: items.length,
    pages: Math.max(1, Math.ceil(items.length / limit)) };
}
function sortOps(items, q, allowed) {
  const sort = q.get('sort') || 'due_date';
  const dir = (q.get('order') || 'asc') === 'desc' ? -1 : 1;
  const prio = { urgente: 0, alta: 1, normal: 2, baixa: 3 };
  const key = (x) => sort === 'priority' ? prio[normPriority(x.priority, 'normal')]
    : sort === 'title' ? String(x.title || x.name || '').toLowerCase()
    : sort === 'created_at' ? String(x.created_at || '')
    : sort === 'status' ? String(x.status || '')
    : String(x.due_key || x.due_date || x.due_at || '9999-12-31');
  return items.sort((a, b) => { const ka = key(a), kb = key(b); return (ka < kb ? -1 : ka > kb ? 1 : 0) * dir; });
}

// ---------------------------------------------------------------------------
// Etapa 01.4 — Minha Rotina e Notificações Internas.
// Reutiliza Central de Tarefas (01.3), follow-ups do CRM e financeiro
// existentes: nenhuma segunda estrutura de tarefas. Alertas temporais
// (atraso/vencimento) são gerados ao abrir/atualizar a plataforma — não há
// agendador em segundo plano simulado; a geração é idempotente (dedupe_key).
// ---------------------------------------------------------------------------
function hasPerm(session, mod, op) {
  if (session.isOwner) return true;
  const perms = (session.user && session.user.effective_permissions) || [];
  return perms.includes(`${mod}:${op}`) || (op === 'read' && perms.includes(`${mod}:write`));
}
function spHour(date) {
  return Number(new Intl.DateTimeFormat('en-GB', { timeZone: OPS_TIMEZONE, hour: '2-digit', hourCycle: 'h23' }).format(date || new Date()));
}
function greetingFor(hour) { return hour < 12 ? 'Bom dia' : (hour < 18 ? 'Boa tarde' : 'Boa noite'); }
function weekRange(key) {
  const d = new Date(key + 'T12:00:00Z'); const dow = (d.getUTCDay() + 6) % 7; // segunda=0
  return { from: addDaysKey(key, -dow), to: addDaysKey(key, 6 - dow) };
}
function isMineTask(session, t) {
  if (session.isOwner) return !t.assignee_id || t.assignee_id === 'owner' || t.creator_id === 'owner' || t.approver_id === 'owner';
  const uid = session.user.id;
  return t.assignee_id === uid || t.creator_id === uid || t.approver_id === uid || (t.participant_ids || []).includes(uid);
}
function priorityScore(t, today) {
  let score = 0; const reasons = [];
  if (t.is_overdue) { score += 100 + Math.min(50, t.overdue_days * 5); reasons.push(`Atrasada há ${t.overdue_days} dia(s)`); }
  if (t.priority === 'urgente') { score += 60; reasons.push('Prioridade urgente'); }
  else if (t.priority === 'alta') { score += 30; reasons.push('Prioridade alta'); }
  if (t.due_key === today) { score += 40; reasons.push('Vence hoje'); }
  else if (t.due_key === addDaysKey(today, 1)) { score += 20; reasons.push('Vence amanhã'); }
  else if (t.due_key && t.due_key > today && t.due_key <= addDaysKey(today, 7)) { score += 10; reasons.push('Vence esta semana'); }
  if (['em_revisao', 'aguardando_aprovacao'].includes(t.status)) { score += 25; reasons.push(t.status === 'em_revisao' ? 'Aguardando revisão' : 'Aguardando aprovação'); }
  if (t.status === 'aguardando_informacoes') { score += 5; reasons.push('Aguardando informações'); }
  return { score, reasons };
}
async function visibleTasks(session) {
  const cache = new Map(); const out = [];
  for (const t of await db.list('tasks')) if (await canSeeTask(session, t, cache)) out.push(decorateTask(t));
  return out;
}
async function enrichRoutineTasks(tasks) {
  const [companies, projects, users] = await Promise.all([db.list('companies'), db.list('projects'), db.list('internal_users')]);
  const cBy = Object.fromEntries(companies.map((c) => [c.id, c.name]));
  const pBy = Object.fromEntries(projects.map((p) => [p.id, p.title]));
  const uBy = Object.fromEntries(users.map((u) => [u.id, u.name]));
  return tasks.map((t) => ({ ...t, company_name: t.company_id ? (cBy[t.company_id] || null) : null,
    project_title: t.project_id ? (pBy[t.project_id] || null) : null,
    assignee_name: t.assignee_id ? (uBy[t.assignee_id] || null) : (t.assignee_type === 'ai_agent' ? 'Agente de IA (futuro)' : null) }));
}
function canSeeAppointment(session, a) {
  if (!a || a.archived_at) return false;
  if (session.isOwner) return true;
  const uid = session.user.id;
  if (a.assignee_id === uid || a.created_by === uid || (a.participant_ids || []).includes(uid)) return true;
  if (a.company_id && !internalCanSeeCompany(session, a.company_id)) return false;
  if (a.department && userDepartmentNames(session).includes(String(a.department).toLowerCase())) return true;
  if (session.user.department_id && a.department_id === session.user.department_id) return true;
  return false;
}
// Alertas temporais idempotentes para o utilizador atual (ao abrir/atualizar).
async function generateTemporalNotifications(session) {
  const today = spDateKey(); const me = session.isOwner ? 'owner' : session.user.id;
  let created = 0;
  const tasks = await visibleTasks(session);
  for (const t of tasks) {
    if (!t.is_overdue) continue;
    const mine = session.isOwner ? true : isMineTask(session, t);
    if (!mine) continue;
    const before = await db.list('internal_notifications', { user_id: me });
    await notifyUser(me, 'tarefa_atrasada', 'Tarefa atrasada: ' + t.title, t.id, t.project_id,
      { dedupe_key: `atrasada:${t.id}:${today}`, company_id: t.company_id || null,
        body: `Prazo ${t.due_key} · ${t.overdue_days} dia(s) de atraso.` });
    const after = await db.list('internal_notifications', { user_id: me });
    if (after.length > before.length) created++;
  }
  if (hasPerm(session, 'financeiro', 'read')) {
    const entries = (await db.list('finance_entries')).filter((e) => !e.paid && e.due_date &&
      String(e.due_date).slice(0, 10) <= addDaysKey(today, 3) &&
      (session.isOwner || (e.company_id && internalCanSeeCompany(session, e.company_id))));
    for (const e of entries) {
      const before = await db.list('internal_notifications', { user_id: me });
      await notifyUser(me, 'vencimento_financeiro', 'Vencimento financeiro: ' + (e.description || 'Lançamento'), null, null,
        { dedupe_key: `financeiro:${e.id}:${String(e.due_date).slice(0, 10)}`, entity_type: 'finance_entry', entity_id: e.id,
          company_id: e.company_id || null, body: `Vence em ${String(e.due_date).slice(0, 10)}.` });
      const after = await db.list('internal_notifications', { user_id: me });
      if (after.length > before.length) created++;
    }
  }
  return created;
}
async function buildRoutine(session, q) {
  await generateRecurrences().catch(() => 0);
  await generateTemporalNotifications(session).catch(() => 0);
  const today = spDateKey();
  const date = /^\d{4}-\d{2}-\d{2}$/.test(q.get('date') || '') ? q.get('date') : today;
  const scope = q.get('scope') === 'mine' ? 'mine' : (q.get('scope') === 'all' ? 'all' : (session.isOwner ? 'all' : 'mine'));
  const canConsolidated = session.isOwner || hasPerm(session, 'relatorios', 'read');
  const allVisible = await enrichRoutineTasks(await visibleTasks(session));
  const mine = allVisible.filter((t) => isMineTask(session, t));
  const base = scope === 'all' && canConsolidated ? allVisible : mine;
  const open = base.filter((t) => !['concluida', 'cancelada'].includes(t.status));
  const wk = weekRange(today); const month = today.slice(0, 7);
  const byDue = (fn) => open.filter((t) => t.due_key && fn(t.due_key));
  const priorities = open.map((t) => ({ ...t, ...priorityScore(t, today) }))
    .filter((t) => t.score > 0).sort((a, b) => b.score - a.score).slice(0, 20);
  // Follow-ups comerciais autorizados (sem duplicar: leitura do CRM).
  const canFollowups = session.isOwner || hasPerm(session, 'comercial', 'read') || hasPerm(session, 'crm', 'read');
  let followups = [];
  if (canFollowups) {
    const companies = (await db.list('companies')).filter((c) => session.isOwner || internalCanSeeCompany(session, c.id));
    const cBy = Object.fromEntries(companies.map((c) => [c.id, c.name])); const cids = new Set(companies.map((c) => c.id));
    followups = (await db.list('followups')).filter((f) => cids.has(f.company_id) && !f.done)
      .map((f) => ({ ...f, company_name: cBy[f.company_id] || null, due_key: f.due_at ? spDateKey(new Date(f.due_at)) : null,
        is_overdue: Boolean(f.due_at && spDateKey(new Date(f.due_at)) < today) }))
      .sort((a, b) => String(a.due_at || '').localeCompare(String(b.due_at || '')));
  }
  // Vencimentos financeiros: só autorizados; sem permissão devolve null.
  let financeDues = null;
  if (hasPerm(session, 'financeiro', 'read')) {
    const companies = await db.list('companies'); const cBy = Object.fromEntries(companies.map((c) => [c.id, c.name]));
    financeDues = (await db.list('finance_entries'))
      .filter((e) => !e.paid && e.due_date && (session.isOwner || (e.company_id && internalCanSeeCompany(session, e.company_id))))
      .map((e) => ({ id: e.id, description: e.description, kind: e.kind, amount_cents: e.amount_cents,
        due_date: String(e.due_date).slice(0, 10), company_id: e.company_id || null,
        company_name: e.company_id ? (cBy[e.company_id] || null) : null,
        is_overdue: String(e.due_date).slice(0, 10) < today }))
      .sort((a, b) => a.due_date.localeCompare(b.due_date)).slice(0, 20);
  }
  const appointments = (await db.list('internal_appointments').catch(() => []))
    .filter((a) => canSeeAppointment(session, a) && (scope === 'all' && canConsolidated ? true :
      (session.isOwner ? (!a.assignee_id || a.assignee_id === 'owner' || a.created_by === 'owner') :
        (a.assignee_id === session.user.id || a.created_by === session.user.id || (a.participant_ids || []).includes(session.user.id)))));
  const upcomingAppointments = appointments.filter((a) => a.date >= today && a.status !== 'cancelado')
    .sort((a, b) => (a.date + (a.time || '')).localeCompare(b.date + (b.time || ''))).slice(0, 20);
  // Agenda do dia escolhido: tarefas + compromissos + follow-ups (+financeiro).
  const agendaItems = [];
  for (const t of base.filter((x) => x.due_key === date && x.status !== 'cancelada')) {
    agendaItems.push({ kind: 'tarefa', id: t.id, title: t.title, time: t.due_time || null,
      department: t.department || null, company_name: t.company_name, project_title: t.project_title,
      priority: t.priority, status: t.status, status_label: t.status_label, assignee_name: t.assignee_name, is_overdue: t.is_overdue });
  }
  for (const a of appointments.filter((x) => x.date === date && x.status !== 'cancelado')) {
    agendaItems.push({ kind: 'compromisso', id: a.id, title: a.title, time: a.time || null, end_time: a.end_time || null,
      department: a.department || null, company_id: a.company_id || null, project_id: a.project_id || null,
      priority: a.priority || 'normal', status: a.status, assignee_id: a.assignee_id || null });
  }
  for (const f of followups.filter((x) => x.due_key === date)) {
    agendaItems.push({ kind: 'followup', id: f.id, title: f.title, time: f.due_at ? new Intl.DateTimeFormat('en-GB', { timeZone: OPS_TIMEZONE, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(new Date(f.due_at)) : null,
      company_name: f.company_name, company_id: f.company_id, priority: f.is_overdue ? 'alta' : 'normal', status: 'pendente' });
  }
  if (financeDues) for (const e of financeDues.filter((x) => x.due_date === date)) {
    agendaItems.push({ kind: 'financeiro', id: e.id, title: e.description, time: null, company_name: e.company_name,
      priority: e.is_overdue ? 'urgente' : 'normal', status: 'pendente', amount_cents: e.amount_cents });
  }
  const timed = agendaItems.filter((i) => i.time).sort((a, b) => a.time.localeCompare(b.time));
  const untimed = agendaItems.filter((i) => !i.time);
  const dueTodayAll = base.filter((t) => t.due_key === today && t.status !== 'cancelada');
  const completedToday = base.filter((t) => t.completed_at && spDateKey(new Date(t.completed_at)) === today);
  const productivity = {
    tasks_today: dueTodayAll.length,
    completed_today: completedToday.length,
    pending: open.length,
    overdue: open.filter((t) => t.is_overdue).length,
    completion_percent_today: dueTodayAll.length ? Math.round(dueTodayAll.filter((t) => t.status === 'concluida').length / dueTodayAll.length * 100) : 0,
    next_deliveries: open.filter((t) => t.due_key && t.due_key >= today).sort((a, b) => a.due_key.localeCompare(b.due_key)).slice(0, 10),
  };
  let consolidated = null;
  if (canConsolidated) {
    const openAll = allVisible.filter((t) => !['concluida', 'cancelada'].includes(t.status));
    const group = (fn) => { const g = {}; for (const t of openAll) { const k = fn(t) || 'Sem vínculo'; g[k] = (g[k] || 0) + 1; } return g; };
    const projects = await db.list('projects');
    consolidated = {
      by_department: group((t) => t.department), by_collaborator: group((t) => t.assignee_name),
      overdue: openAll.filter((t) => t.is_overdue).length,
      awaiting_review: openAll.filter((t) => ['em_revisao', 'aguardando_aprovacao'].includes(t.status)).length,
      projects_with_pending: projects.filter((p) => !p.archived_at && openAll.some((t) => t.project_id === p.id)).length,
      open_total: openAll.length,
    };
  }
  const me = session.isOwner ? 'owner' : session.user.id;
  const unread = (await db.list('internal_notifications', { user_id: me })).filter((n) => !n.read_at).length;
  return {
    ok: true, timezone: OPS_TIMEZONE, date: today, agenda_date: date, scope,
    greeting: greetingFor(spHour()), user_name: session.isOwner ? 'João' : (session.user.name || session.user.email),
    is_owner: Boolean(session.isOwner), can_consolidated: canConsolidated,
    can_finance: Boolean(financeDues), unread_notifications: unread,
    counts: { today: byDue((d) => d === today).length, tomorrow: byDue((d) => d === addDaysKey(today, 1)).length,
      week: byDue((d) => d >= wk.from && d <= wk.to).length, month: byDue((d) => d.startsWith(month)).length,
      overdue: open.filter((t) => t.is_overdue).length, urgent: open.filter((t) => t.priority === 'urgente').length,
      review: open.filter((t) => ['em_revisao', 'aguardando_aprovacao'].includes(t.status)).length,
      completed_today: completedToday.length, open: open.length },
    sections: {
      today: byDue((d) => d === today), tomorrow: byDue((d) => d === addDaysKey(today, 1)),
      week: byDue((d) => d >= wk.from && d <= wk.to), month: byDue((d) => d.startsWith(month)),
      overdue: open.filter((t) => t.is_overdue), urgent: open.filter((t) => t.priority === 'urgente'),
      review: open.filter((t) => ['em_revisao', 'aguardando_aprovacao'].includes(t.status)),
      completed: base.filter((t) => t.status === 'concluida').slice(0, 20),
    },
    priorities, agenda: { date, timed, untimed }, appointments: upcomingAppointments,
    followups: followups.slice(0, 20), finance_dues: financeDues, productivity, consolidated,
    // Etapa 01.5 — espaço preparado para relatórios/recomendações/aprovações
    // dos agentes na Minha Rotina, sem registos fictícios: listas vazias e
    // estado "não configurado" até à Etapa 02. Só para dono/ai_studio:read.
    ai_studio: (session.isOwner || ((session.user.effective_permissions || []).some((x) => x.startsWith('ai_studio:'))))
      ? { status: 'nao_configurado', status_label: 'Em breve — Etapa 02', agents_active: 0,
          reports: [], recommendations: [], suggested_tasks: [], pending_approvals: [],
          scheduled_meetings: [], alerts: [] }
      : null,
    temporal_alerts_note: 'Alertas de atraso e vencimento são gerados ao abrir ou atualizar a plataforma (sem agendador em segundo plano nesta etapa).',
  };
}

// Rotas /api/internal/{departments,projects,tasks,templates,recurrences,
// notifications,routine-summary} — Etapa 01.3. Devolve true se tratou a rota.
async function handleOpsRoutes(req, res, method, pathname, parts, url, body) {
  const resource = parts[2];
  if (!['departments', 'projects', 'tasks', 'templates', 'recurrences', 'notifications', 'routine-summary', 'routine', 'appointments'].includes(resource)) return false;
  await ensureOpsSeed();
  const q = url.searchParams;
  const id = parts[3] ? decodeURIComponent(parts[3]) : null;
  const sub = parts[4] || null;
  const subId = parts[5] ? decodeURIComponent(parts[5]) : null;

  // --- Resumo para a futura Minha Rotina (01.4), sem duplicar estruturas ---
  if (resource === 'routine-summary' && method === 'GET') {
    const session = await requireInternal(req, res, 'tarefas:read'); if (!session) return true;
    await generateRecurrences().catch(() => 0);
    const cache = new Map(); const today = spDateKey();
    const all = [];
    for (const t of await db.list('tasks')) if (await canSeeTask(session, t, cache)) all.push(decorateTask(t));
    const open = all.filter((t) => !['concluida', 'cancelada'].includes(t.status));
    const companies = (await db.list('companies')).filter((c) => session.isOwner || internalCanSeeCompany(session, c.id));
    const cids = new Set(companies.map((c) => c.id));
    const followups = (await db.list('followups')).filter((f) => cids.has(f.company_id) && !f.done);
    return sendJson(res, 200, { ok: true, timezone: OPS_TIMEZONE, date: today,
      today: open.filter((t) => t.due_key === today).length,
      overdue: open.filter((t) => t.is_overdue).length,
      upcoming: open.filter((t) => t.due_key && t.due_key > today).length,
      urgent: open.filter((t) => t.priority === 'urgente').length,
      pending_approvals: open.filter((t) => t.status === 'aguardando_aprovacao').length,
      completed_today: all.filter((t) => t.completed_at && spDateKey(new Date(t.completed_at)) === today).length,
      recurring_open: open.filter((t) => t.recurrence_id).length,
      commercial_followups_open: followups.length,
      progress_today_percent: (() => { const due = all.filter((t) => t.due_key === today && t.status !== 'cancelada'); return due.length ? Math.round(due.filter((t) => t.status === 'concluida').length / due.length * 100) : 0; })(),
    }), true;
  }

  // --- Minha Rotina (01.4) ---
  if (resource === 'routine') {
    if (method !== 'GET') return sendError(res, 404, 'Rota não encontrada.'), true;
    const session = await requireInternal(req, res, 'tarefas:read'); if (!session) return true;
    return sendJson(res, 200, await buildRoutine(session, q)), true;
  }

  // --- Compromissos internos (agenda da Minha Rotina, 01.4) ---
  if (resource === 'appointments') {
    const session = await requireInternal(req, res, method === 'GET' ? 'tarefas:read' : 'tarefas:write');
    if (!session) return true;
    if (method === 'GET' && !id) {
      let rows = (await db.list('internal_appointments').catch(() => [])).filter((a) => canSeeAppointment(session, a));
      if (q.get('date')) rows = rows.filter((a) => a.date === q.get('date'));
      if (q.get('from')) rows = rows.filter((a) => a.date >= q.get('from'));
      if (q.get('to')) rows = rows.filter((a) => a.date <= q.get('to'));
      rows.sort((a, b) => (a.date + (a.time || '')).localeCompare(b.date + (b.time || '')));
      const pg = paginate(rows, q);
      return sendJson(res, 200, { ok: true, appointments: pg.items, pagination: pg, timezone: OPS_TIMEZONE }), true;
    }
    const validateAppt = async (body, existing) => {
      const out = {};
      if (body.title !== undefined) { out.title = String(body.title || '').trim(); if (!out.title) return { error: 'title é obrigatório.' }; }
      if (body.date !== undefined) { out.date = String(body.date || '').slice(0, 10); if (!/^\d{4}-\d{2}-\d{2}$/.test(out.date)) return { error: 'date inválida (AAAA-MM-DD).' }; }
      for (const f of ['time', 'end_time']) if (body[f] !== undefined) {
        out[f] = body[f] ? String(body[f]).slice(0, 5) : null;
        if (out[f] && !/^\d{2}:\d{2}$/.test(out[f])) return { error: f + ' inválida (HH:MM).' };
      }
      if (body.description !== undefined) out.description = body.description || null;
      if (body.priority !== undefined) { const pr = normPriority(body.priority); if (!pr) return { error: 'priority inválida.' }; out.priority = pr; }
      if (body.status !== undefined) {
        if (!['agendado', 'confirmado', 'concluido', 'cancelado'].includes(body.status)) return { error: 'status inválido.' };
        out.status = body.status;
      }
      if (body.department_id !== undefined || body.department !== undefined) {
        const d = await resolveDepartment(body.department_id || body.department || null);
        if (d.error) return d; out.department_id = d.department_id; out.department = d.department;
      }
      if (body.company_id !== undefined) {
        out.company_id = body.company_id || null;
        if (out.company_id) {
          const c = await db.get('companies', out.company_id).catch(() => null);
          if (!c) return { error: 'Cliente vinculado inexistente.' };
          if (!session.isOwner && !internalCanSeeCompany(session, out.company_id)) return { error: 'Cliente não atribuído a este colaborador.', status: 403 };
        }
      }
      if (body.project_id !== undefined) {
        out.project_id = body.project_id || null;
        if (out.project_id) {
          const proj = await db.get('projects', out.project_id).catch(() => null);
          if (!proj || !(await canSeeProject(session, proj))) return { error: 'Projeto não encontrado.', status: 404 };
        }
      }
      if (body.assignee_type !== undefined && body.assignee_type === 'ai_agent') {
        return { error: 'Agentes de IA ainda não têm agenda (Etapa 02).', status: 400 };
      }
      if (body.assignee_id !== undefined) {
        out.assignee_id = body.assignee_id || null;
        if (out.assignee_id && out.assignee_id !== 'owner' && !(await validInternalUserId(out.assignee_id))) return { error: 'Responsável inexistente ou desativado.' };
      }
      if (body.participant_ids !== undefined) {
        if (!Array.isArray(body.participant_ids)) return { error: 'participant_ids tem de ser uma lista.' };
        out.participant_ids = [...new Set(body.participant_ids.map(String))];
        for (const pid of out.participant_ids) if (!(await validInternalUserId(pid))) return { error: 'Participante inexistente ou desativado.' };
      }
      return { patch: out };
    };
    if (method === 'POST' && !id) {
      if (!String(body.title || '').trim() || !body.date) return sendError(res, 400, 'title e date são obrigatórios.'), true;
      const v = await validateAppt(body); if (v.error) return sendError(res, v.status || 400, v.error), true;
      const actor = actorOf(session);
      const appt = await db.insert('internal_appointments', { title: v.patch.title, date: v.patch.date,
        time: v.patch.time || null, end_time: v.patch.end_time || null, description: v.patch.description || null,
        department_id: v.patch.department_id || null, department: v.patch.department || null,
        company_id: v.patch.company_id || null, project_id: v.patch.project_id || null,
        assignee_id: v.patch.assignee_id !== undefined ? v.patch.assignee_id : (session.user ? session.user.id : 'owner'),
        assignee_type: 'human', participant_ids: v.patch.participant_ids || [],
        priority: v.patch.priority || 'normal', status: v.patch.status || 'agendado', kind: 'compromisso',
        created_by: actor.id, created_by_type: actor.type });
      await opsHistory(session, 'criar_compromisso', null, appt.project_id, { appointment_id: appt.id, title: appt.title, date: appt.date });
      await notifyMany([appt.assignee_id, ...(appt.participant_ids || [])], 'compromisso', 'Novo compromisso: ' + appt.title, null, appt.project_id,
        { entity_type: 'appointment', entity_id: appt.id, company_id: appt.company_id, actor_id: actor.id, actor_type: actor.type, skip_actor: true });
      return sendJson(res, 201, { ok: true, appointment: appt }), true;
    }
    const appt = id ? await db.get('internal_appointments', id).catch(() => null) : null;
    if (!appt || !canSeeAppointment(session, appt)) return sendError(res, 404, 'Compromisso não encontrado.'), true;
    if (method === 'GET' && !sub) return sendJson(res, 200, { ok: true, appointment: appt }), true;
    if (method === 'PUT' && !sub) {
      const v = await validateAppt(body, appt); if (v.error) return sendError(res, v.status || 400, v.error), true;
      v.patch.updated_at = new Date().toISOString();
      const updated = await db.update('internal_appointments', id, v.patch);
      await opsHistory(session, 'editar_compromisso', null, updated.project_id, { appointment_id: id, fields: Object.keys(v.patch) });
      return sendJson(res, 200, { ok: true, appointment: updated }), true;
    }
    if (method === 'DELETE' && !sub) {
      const updated = await db.update('internal_appointments', id, { archived_at: new Date().toISOString(), status: 'cancelado', updated_at: new Date().toISOString() });
      await opsHistory(session, 'arquivar_compromisso', null, appt.project_id, { appointment_id: id });
      return sendJson(res, 200, { ok: true, appointment: updated, archived: true }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Notificações internas (01.4: central real, persistida, sem duplicar) ---
  if (resource === 'notifications') {
    const session = await requireInternal(req, res, null); if (!session) return true;
    const me = session.isOwner ? 'owner' : session.user.id;
    if (method === 'GET' && !id) {
      await generateTemporalNotifications(session).catch(() => 0);
      let rows = await db.list('internal_notifications', { user_id: me });
      const unreadTotal = rows.filter((n) => !n.read_at).length;
      if (q.get('unread') === 'true') rows = rows.filter((n) => !n.read_at);
      if (q.get('kind')) rows = rows.filter((n) => n.kind === q.get('kind'));
      if (q.get('q')) rows = rows.filter((n) => (n.title + ' ' + (n.body || '')).toLowerCase().includes(q.get('q').toLowerCase()));
      rows.sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
      const pg = paginate(rows, q);
      return sendJson(res, 200, { ok: true, notifications: pg.items, unread: unreadTotal, pagination: pg,
        temporal_alerts_note: 'Alertas de atraso e vencimento são gerados ao abrir ou atualizar a plataforma (sem agendador em segundo plano nesta etapa).' }), true;
    }
    if (method === 'POST' && id === 'read-all') {
      const rows = (await db.list('internal_notifications', { user_id: me })).filter((n) => !n.read_at);
      for (const n of rows) await db.update('internal_notifications', n.id, { read_at: new Date().toISOString() });
      return sendJson(res, 200, { ok: true, marked: rows.length, unread: 0 }), true;
    }
    if (method === 'POST' && id && sub === 'read') {
      const n = await db.get('internal_notifications', id).catch(() => null);
      if (!n || n.user_id !== me) return sendError(res, 404, 'Notificação não encontrada.'), true;
      return sendJson(res, 200, { ok: true, notification: await db.update('internal_notifications', id, { read_at: new Date().toISOString() }) }), true;
    }
    if (method === 'GET' && id && !sub) {
      const n = await db.get('internal_notifications', id).catch(() => null);
      if (!n || n.user_id !== me) return sendError(res, 404, 'Notificação não encontrada.'), true;
      return sendJson(res, 200, { ok: true, notification: n }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Departamentos ---
  if (resource === 'departments') {
    if (method === 'GET' && !id) {
      const session = await requireInternal(req, res, 'projetos:read'); if (!session) return true;
      const [depts, users, projects, tasks] = await Promise.all([db.list('departments'), db.list('internal_users'), db.list('projects'), db.list('tasks')]);
      let out = depts.map((d) => {
        const dTasks = tasks.filter((t) => t.department_id === d.id && !t.archived_at);
        return { ...d, members: users.filter((u) => u.department_id === d.id || String(u.department || '').toLowerCase() === String(d.name).toLowerCase())
            .map((u) => ({ id: u.id, name: u.name, email: u.email, active: u.active !== false })),
          indicators: { projects: projects.filter((p) => p.department_id === d.id && !p.archived_at).length,
            tasks_open: dTasks.filter((t) => !['concluida', 'cancelada'].includes(normTaskStatus(t.status))).length,
            tasks_overdue: dTasks.map(decorateTask).filter((t) => t.is_overdue).length,
            tasks_completed: dTasks.filter((t) => normTaskStatus(t.status) === 'concluida').length } };
      }).sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0));
      if (q.get('active') === 'true') out = out.filter((d) => d.active !== false && !d.archived_at);
      if (q.get('q')) out = out.filter((d) => String(d.name).toLowerCase().includes(q.get('q').toLowerCase()));
      const pg = paginate(out, q);
      return sendJson(res, 200, { ok: true, departments: pg.items, pagination: pg }), true;
    }
    // Gestão de departamentos: só o proprietário.
    const session = await requireInternal(req, res, null); if (!session) return true;
    if (!session.isOwner) return sendError(res, 403, 'Departamentos são geridos pelo proprietário.'), true;
    if (method === 'POST' && !id) {
      const name = String(body.name || '').trim(); if (!name) return sendError(res, 400, 'name é obrigatório.'), true;
      const all = await db.list('departments');
      if (all.some((d) => String(d.name).toLowerCase() === name.toLowerCase())) return sendError(res, 400, 'Já existe um departamento com esse nome.'), true;
      if (body.responsible_id && !(await validInternalUserId(body.responsible_id))) return sendError(res, 400, 'Responsável inexistente ou desativado.'), true;
      const dept = await db.insert('departments', { name, description: body.description || null,
        responsible_id: body.responsible_id || null, sort_order: Number(body.sort_order) || all.length + 1, active: body.active !== false });
      await opsHistory(session, 'criar_departamento', null, null, { department_id: dept.id, name });
      return sendJson(res, 201, { ok: true, department: dept }), true;
    }
    const dept = id ? await db.get('departments', id).catch(() => null) : null;
    if (!dept) return sendError(res, 404, 'Departamento não encontrado.'), true;
    if (method === 'PUT' && !sub) {
      const patch = { updated_at: new Date().toISOString() };
      if (body.name !== undefined) {
        patch.name = String(body.name || '').trim(); if (!patch.name) return sendError(res, 400, 'name é obrigatório.'), true;
        const all = await db.list('departments');
        if (all.some((d) => d.id !== id && String(d.name).toLowerCase() === patch.name.toLowerCase())) return sendError(res, 400, 'Já existe um departamento com esse nome.'), true;
      }
      if (body.description !== undefined) patch.description = body.description || null;
      if (body.responsible_id !== undefined) {
        patch.responsible_id = body.responsible_id || null;
        if (patch.responsible_id && !(await validInternalUserId(patch.responsible_id))) return sendError(res, 400, 'Responsável inexistente ou desativado.'), true;
      }
      if (body.sort_order !== undefined) patch.sort_order = Number(body.sort_order) || 0;
      if (body.active !== undefined) { patch.active = Boolean(body.active); if (patch.active) patch.archived_at = null; }
      const updated = await db.update('departments', id, patch);
      await opsHistory(session, 'editar_departamento', null, null, { department_id: id, fields: Object.keys(patch) });
      return sendJson(res, 200, { ok: true, department: updated }), true;
    }
    if ((method === 'DELETE' && !sub) || (method === 'POST' && sub === 'archive')) {
      const [users, projects, tasks] = await Promise.all([db.list('internal_users'), db.list('projects'), db.list('tasks')]);
      const linkedUsers = users.filter((u) => u.department_id === id || String(u.department || '').toLowerCase() === String(dept.name).toLowerCase());
      const linkedProjects = projects.filter((p) => p.department_id === id);
      const linkedTasks = tasks.filter((t) => t.department_id === id);
      const linked = linkedUsers.length + linkedProjects.length + linkedTasks.length;
      if (method === 'DELETE' && linked && !body.transfer_to && body.archive !== true) {
        return sendError(res, 409, `Departamento com ${linked} registo(s) vinculado(s). Indique transfer_to ou archive=true.`), true;
      }
      if (body.transfer_to) {
        const target = await db.get('departments', body.transfer_to).catch(() => null);
        if (!target || target.id === id) return sendError(res, 400, 'transfer_to inválido.'), true;
        for (const u of linkedUsers) await db.update('internal_users', u.id, { department_id: target.id, department: target.name });
        for (const p of linkedProjects) await db.update('projects', p.id, { department_id: target.id, department: target.name });
        for (const t of linkedTasks) await db.update('tasks', t.id, { department_id: target.id, department: target.name });
      }
      const updated = await db.update('departments', id, { active: false, archived_at: new Date().toISOString(), updated_at: new Date().toISOString() });
      await opsHistory(session, 'arquivar_departamento', null, null, { department_id: id, linked, transfer_to: body.transfer_to || null });
      return sendJson(res, 200, { ok: true, department: updated, archived: true, transferred: body.transfer_to ? linked : 0 }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Modelos reutilizáveis ---
  if (resource === 'templates') {
    if (method === 'GET' && !id) {
      const session = await requireInternal(req, res, 'tarefas:read'); if (!session) return true;
      let rows = await db.list('task_templates');
      if (q.get('active') === 'true') rows = rows.filter((t) => t.active !== false);
      return sendJson(res, 200, { ok: true, templates: rows }), true;
    }
    if (method === 'POST' && id && sub === 'apply') {
      const session = await requireInternal(req, res, 'tarefas:write'); if (!session) return true;
      const tpl = await db.get('task_templates', id).catch(() => null);
      if (!tpl || tpl.active === false) return sendError(res, 404, 'Modelo não encontrado.'), true;
      const items = Array.isArray(tpl.items) ? tpl.items : [];
      let project = null;
      if (body.project_id) {
        project = await db.get('projects', body.project_id).catch(() => null);
        if (!project || !(await canSeeProject(session, project))) return sendError(res, 404, 'Projeto não encontrado.'), true;
      } else {
        const v = await validateTaskInput(session, { company_id: body.company_id || null, department_id: body.department_id || tpl.department_id || null });
        if (v.error) return sendError(res, v.status || 400, v.error), true;
        project = await db.insert('projects', { title: body.title || tpl.name, description: tpl.description || null,
          company_id: v.patch.company_id || null, department_id: v.patch.department_id || null, department: v.patch.department || null,
          responsible_id: body.responsible_id || (session.user ? session.user.id : null),
          member_ids: Array.isArray(body.member_ids) ? body.member_ids : [],
          status: 'planejado', priority: normPriority(body.priority, 'normal'), visibility: 'internal',
          created_by: actorOf(session).id, created_by_type: actorOf(session).type });
        await opsHistory(session, 'criar_projeto_modelo', null, project.id, { template_id: tpl.id });
      }
      const createdTasks = [];
      for (const item of items) {
        const title = typeof item === 'string' ? item : item.title;
        if (!title) continue;
        const t = await db.insert('tasks', { title, description: (item && item.description) || null,
          project_id: project.id, company_id: project.company_id || null,
          department_id: project.department_id || null, department: project.department || null,
          status: 'pendente', priority: normPriority(item && item.priority, 'normal'),
          assignee_id: body.assignee_id || project.responsible_id || null, assignee_type: 'human',
          visibility: 'internal', template_id: tpl.id, version: 1,
          creator_id: actorOf(session).id, creator_type: actorOf(session).type });
        createdTasks.push(decorateTask(t));
      }
      return sendJson(res, 201, { ok: true, project: await decorateProject(project), tasks: createdTasks, created: createdTasks.length }), true;
    }
    const session = await requireInternal(req, res, null); if (!session) return true;
    if (!session.isOwner) return sendError(res, 403, 'Modelos são geridos pelo proprietário.'), true;
    const cleanItems = (items) => Array.isArray(items)
      ? items.map((i) => typeof i === 'string' ? { title: i } : { title: String((i && i.title) || '').trim(), description: (i && i.description) || null, priority: normPriority(i && i.priority, 'normal') }).filter((i) => i.title)
      : null;
    if (method === 'POST' && !id) {
      const name = String(body.name || '').trim(); const items = cleanItems(body.items);
      if (!name || !items || !items.length) return sendError(res, 400, 'name e items (com títulos) são obrigatórios.'), true;
      const tpl = await db.insert('task_templates', { name, description: body.description || null,
        kind: ['project', 'task'].includes(body.kind) ? body.kind : 'project',
        department_id: body.department_id || null, items, active: body.active !== false, created_by: 'owner' });
      return sendJson(res, 201, { ok: true, template: tpl }), true;
    }
    const tpl = id ? await db.get('task_templates', id).catch(() => null) : null;
    if (!tpl) return sendError(res, 404, 'Modelo não encontrado.'), true;
    if (method === 'PUT' && !sub) {
      const patch = { updated_at: new Date().toISOString() };
      if (body.name !== undefined) patch.name = String(body.name || '').trim();
      if (body.description !== undefined) patch.description = body.description || null;
      if (body.items !== undefined) { const items = cleanItems(body.items); if (!items || !items.length) return sendError(res, 400, 'items inválidos.'), true; patch.items = items; }
      if (body.active !== undefined) patch.active = Boolean(body.active);
      if (body.department_id !== undefined) patch.department_id = body.department_id || null;
      return sendJson(res, 200, { ok: true, template: await db.update('task_templates', id, patch) }), true;
    }
    if (method === 'DELETE' && !sub) {
      return sendJson(res, 200, { ok: true, template: await db.update('task_templates', id, { active: false, updated_at: new Date().toISOString() }), archived: true }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Recorrências ---
  if (resource === 'recurrences') {
    if (method === 'POST' && id === 'run') {
      const session = await requireInternal(req, res, 'tarefas:write'); if (!session) return true;
      const created = await generateRecurrences(body.up_to || undefined);
      return sendJson(res, 200, { ok: true, created }), true;
    }
    if (method === 'GET' && !id) {
      const session = await requireInternal(req, res, 'tarefas:read'); if (!session) return true;
      let rows = await db.list('task_recurrences');
      if (!session.isOwner) rows = rows.filter((r) => !r.company_id || internalCanSeeCompany(session, r.company_id));
      return sendJson(res, 200, { ok: true, recurrences: rows }), true;
    }
    const session = await requireInternal(req, res, 'tarefas:write'); if (!session) return true;
    const validateRec = async (b, existing) => {
      const out = {};
      if (b.title !== undefined) { out.title = String(b.title || '').trim(); if (!out.title) return { error: 'title é obrigatório.' }; }
      if (b.frequency !== undefined) {
        if (!['daily', 'weekly', 'monthly', 'weekdays', 'custom'].includes(b.frequency)) return { error: 'frequency inválida (daily|weekly|monthly|weekdays|custom).' };
        out.frequency = b.frequency;
      }
      if (b.interval_count !== undefined) out.interval_count = Math.max(1, Number(b.interval_count) || 1);
      if (b.weekdays !== undefined) {
        if (!Array.isArray(b.weekdays) || b.weekdays.some((d) => ![0,1,2,3,4,5,6].includes(Number(d)))) return { error: 'weekdays inválidos (0=domingo).' };
        out.weekdays = [...new Set(b.weekdays.map(Number))];
      }
      if (b.day_of_month !== undefined) out.day_of_month = b.day_of_month ? Math.min(31, Math.max(1, Number(b.day_of_month))) : null;
      for (const f of ['description', 'time_of_day', 'start_date', 'end_date']) if (b[f] !== undefined) out[f] = b[f] || null;
      const tv = await validateTaskInput(session, { company_id: b.company_id, project_id: b.project_id,
        department_id: b.department_id, assignee_id: b.assignee_id, priority: b.priority, tags: b.tags,
        requires_approval: b.requires_approval });
      if (tv.error) return tv;
      Object.assign(out, tv.patch); delete out.assignee_type;
      if (b.active !== undefined) out.active = Boolean(b.active);
      return { patch: out };
    };
    if (method === 'POST' && !id) {
      if (!body.title || !body.frequency) return sendError(res, 400, 'title e frequency são obrigatórios.'), true;
      const v = await validateRec(body); if (v.error) return sendError(res, v.status || 400, v.error), true;
      const rec = await db.insert('task_recurrences', { ...v.patch, start_date: v.patch.start_date || spDateKey(),
        active: v.patch.active !== false, created_by: actorOf(session).id });
      const created = await generateRecurrences();
      const fresh = await db.get('task_recurrences', rec.id);
      return sendJson(res, 201, { ok: true, recurrence: fresh, generated_now: created }), true;
    }
    const rec = id ? await db.get('task_recurrences', id).catch(() => null) : null;
    if (!rec || (!session.isOwner && rec.company_id && !internalCanSeeCompany(session, rec.company_id))) return sendError(res, 404, 'Recorrência não encontrada.'), true;
    if (method === 'PUT' && !sub) {
      const v = await validateRec(body, rec); if (v.error) return sendError(res, v.status || 400, v.error), true;
      return sendJson(res, 200, { ok: true, recurrence: await db.update('task_recurrences', id, { ...v.patch, updated_at: new Date().toISOString() }) }), true;
    }
    if (method === 'DELETE' && !sub) {
      return sendJson(res, 200, { ok: true, recurrence: await db.update('task_recurrences', id, { active: false, updated_at: new Date().toISOString() }), deactivated: true }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Projetos ---
  if (resource === 'projects') {
    if (method === 'GET' && !id) {
      const session = await requireInternal(req, res, 'projetos:read'); if (!session) return true;
      const allTasks = await db.list('tasks');
      let rows = [];
      for (const p of await db.list('projects')) if (await canSeeProject(session, p)) rows.push(await decorateProject(p, allTasks.filter((t) => t.project_id === p.id)));
      if (q.get('q')) rows = rows.filter((p) => (p.title + ' ' + (p.description || '')).toLowerCase().includes(q.get('q').toLowerCase()));
      if (q.get('status')) rows = rows.filter((p) => p.status === normProjectStatus(q.get('status')));
      if (q.get('department_id')) rows = rows.filter((p) => p.department_id === q.get('department_id'));
      if (q.get('company_id')) rows = rows.filter((p) => p.company_id === q.get('company_id'));
      if (q.get('responsible_id')) rows = rows.filter((p) => p.responsible_id === q.get('responsible_id'));
      if (q.get('mine') === 'true' && session.user) rows = rows.filter((p) => p.responsible_id === session.user.id || (p.member_ids || []).includes(session.user.id));
      sortOps(rows, q); const pg = paginate(rows, q);
      return sendJson(res, 200, { ok: true, projects: pg.items, pagination: pg, statuses: PROJECT_STATUS_LABELS }), true;
    }
    if (method === 'POST' && !id) {
      const session = await requireInternal(req, res, 'projetos:write'); if (!session) return true;
      if (!String(body.title || '').trim()) return sendError(res, 400, 'title é obrigatório.'), true;
      const v = await validateTaskInput(session, { company_id: body.company_id || null, department_id: body.department_id || body.department || null, priority: body.priority });
      if (v.error) return sendError(res, v.status || 400, v.error), true;
      const status = body.status ? normProjectStatus(body.status) : 'planejado';
      if (!status) return sendError(res, 400, 'status inválido. Use: ' + PROJECT_STATUSES.join(', ')), true;
      if (body.responsible_id && !(await validInternalUserId(body.responsible_id))) return sendError(res, 400, 'Responsável inexistente ou desativado.'), true;
      const members = Array.isArray(body.member_ids) ? [...new Set(body.member_ids.map(String))] : [];
      for (const m of members) if (!(await validInternalUserId(m))) return sendError(res, 400, 'Participante inexistente ou desativado.'), true;
      const project = await db.insert('projects', { title: String(body.title).trim(), description: body.description || null,
        objective: body.objective || null, company_id: v.patch.company_id || null, contract_id: body.contract_id || null,
        department_id: v.patch.department_id || null, department: v.patch.department || null,
        responsible_id: body.responsible_id || (session.user ? session.user.id : null), responsible_type: 'human',
        member_ids: members, start_date: body.start_date || null, due_date: body.due_date || null,
        priority: v.patch.priority || 'normal', status, visibility: 'internal',
        created_by: actorOf(session).id, created_by_type: actorOf(session).type });
      await opsHistory(session, 'criar_projeto', null, project.id, { title: project.title });
      for (const m of members) await notifyUser(m, 'projeto', 'Foi adicionado ao projeto: ' + project.title, null, project.id);
      return sendJson(res, 201, { ok: true, project: await decorateProject(project, []) }), true;
    }
    // Projeto individual e sub-recursos
    const writeNeeded = method !== 'GET';
    const session = await requireInternal(req, res, sub === 'tasks' ? (writeNeeded ? 'tarefas:write' : 'tarefas:read') : (writeNeeded ? 'projetos:write' : 'projetos:read'));
    if (!session) return true;
    const project = id ? await db.get('projects', id).catch(() => null) : null;
    if (!project || !(await canSeeProject(session, project))) return sendError(res, 404, 'Projeto não encontrado.'), true;
    if (method === 'GET' && !sub) {
      const tasks = (await db.list('tasks', { project_id: id })).filter((t) => !t.archived_at).map(decorateTask);
      const attachments = await db.list('task_attachments', { project_id: id });
      const history = await db.list('task_history', { project_id: id });
      return sendJson(res, 200, { ok: true, project: await decorateProject(project), tasks, attachments, history: history.slice(0, 100) }), true;
    }
    if (method === 'PUT' && !sub) {
      const patch = { updated_at: new Date().toISOString() };
      if (body.title !== undefined) { patch.title = String(body.title || '').trim(); if (!patch.title) return sendError(res, 400, 'title é obrigatório.'), true; }
      for (const f of ['description', 'objective', 'start_date', 'due_date', 'contract_id']) if (body[f] !== undefined) patch[f] = body[f] || null;
      if (body.status !== undefined) { const st = normProjectStatus(body.status); if (!st) return sendError(res, 400, 'status inválido.'), true; patch.status = st; }
      const v = await validateTaskInput(session, { company_id: body.company_id, department_id: body.department_id !== undefined ? body.department_id : body.department, priority: body.priority });
      if (v.error) return sendError(res, v.status || 400, v.error), true;
      Object.assign(patch, v.patch); delete patch.assignee_type;
      if (body.responsible_id !== undefined) {
        patch.responsible_id = body.responsible_id || null;
        if (patch.responsible_id && !(await validInternalUserId(patch.responsible_id))) return sendError(res, 400, 'Responsável inexistente ou desativado.'), true;
      }
      if (body.member_ids !== undefined) {
        if (!Array.isArray(body.member_ids)) return sendError(res, 400, 'member_ids tem de ser uma lista.'), true;
        patch.member_ids = [...new Set(body.member_ids.map(String))];
        for (const m of patch.member_ids) if (!(await validInternalUserId(m))) return sendError(res, 400, 'Participante inexistente ou desativado.'), true;
      }
      const updated = await db.update('projects', id, patch);
      await opsHistory(session, 'editar_projeto', null, id, { fields: Object.keys(patch) });
      return sendJson(res, 200, { ok: true, project: await decorateProject(updated) }), true;
    }
    if (method === 'DELETE' && !sub) {
      const updated = await db.update('projects', id, { archived_at: new Date().toISOString(), status: 'cancelado', updated_at: new Date().toISOString() });
      await opsHistory(session, 'arquivar_projeto', null, id, {});
      return sendJson(res, 200, { ok: true, project: await decorateProject(updated), archived: true }), true;
    }
    if (sub === 'tasks' && !subId) {
      if (method === 'GET') {
        const cache = new Map([[id, project]]);
        const rows = [];
        for (const t of await db.list('tasks', { project_id: id })) if (await canSeeTask(session, t, cache)) rows.push(decorateTask(t));
        sortOps(rows, q);
        return sendJson(res, 200, { ok: true, tasks: rows }), true;
      }
      if (method === 'POST') {
        return await createOpsTask(req, res, session, { ...body, project_id: id }), true;
      }
    }
    if (sub === 'tasks' && subId && parts[6] === 'status' && method === 'POST') {
      // Compatibilidade 01.2 + novos status.
      const task = await db.get('tasks', subId).catch(() => null);
      if (!task || task.project_id !== id || !(await canSeeTask(session, task))) return sendError(res, 404, 'Tarefa não encontrada.'), true;
      return await updateOpsTaskStatus(req, res, session, task, body.status), true;
    }
    if (sub === 'attachments') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, attachments: await db.list('task_attachments', { project_id: id }) }), true;
      if (method === 'POST') return await createAttachment(res, session, body, null, id), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }

  // --- Tarefas (central) ---
  if (resource === 'tasks') {
    if (method === 'GET' && !id) {
      const session = await requireInternal(req, res, 'tarefas:read'); if (!session) return true;
      await generateRecurrences().catch(() => 0);
      const cache = new Map(); let rows = [];
      for (const t of await db.list('tasks')) if (await canSeeTask(session, t, cache)) rows.push(decorateTask(t));
      if (q.get('view') === 'mine' && session.user) rows = rows.filter((t) => t.assignee_id === session.user.id || (t.participant_ids || []).includes(session.user.id));
      if (q.get('q')) rows = rows.filter((t) => (t.title + ' ' + (t.description || '') + ' ' + (t.tags || []).join(' ')).toLowerCase().includes(q.get('q').toLowerCase()));
      if (q.get('status')) rows = rows.filter((t) => t.status === normTaskStatus(q.get('status')));
      if (q.get('priority')) rows = rows.filter((t) => t.priority === normPriority(q.get('priority')));
      if (q.get('department_id')) rows = rows.filter((t) => t.department_id === q.get('department_id'));
      if (q.get('company_id')) rows = rows.filter((t) => t.company_id === q.get('company_id'));
      if (q.get('project_id')) rows = rows.filter((t) => t.project_id === q.get('project_id'));
      if (q.get('assignee_id')) rows = rows.filter((t) => t.assignee_id === q.get('assignee_id'));
      if (q.get('parent_task_id')) rows = rows.filter((t) => t.parent_task_id === q.get('parent_task_id'));
      if (q.get('overdue') === 'true') rows = rows.filter((t) => t.is_overdue);
      if (q.get('due_from')) rows = rows.filter((t) => t.due_key && t.due_key >= q.get('due_from'));
      if (q.get('due_to')) rows = rows.filter((t) => t.due_key && t.due_key <= q.get('due_to'));
      if (q.get('group_by')) {
        const field = { cliente: 'company_id', departamento: 'department_id', responsavel: 'assignee_id', projeto: 'project_id', status: 'status' }[q.get('group_by')];
        if (field) {
          const groups = {};
          for (const t of rows) { const k = t[field] || 'sem_vinculo'; (groups[k] = groups[k] || []).push(t); }
          return sendJson(res, 200, { ok: true, groups, total: rows.length, statuses: TASK_STATUS_LABELS, timezone: OPS_TIMEZONE }), true;
        }
      }
      sortOps(rows, q); const pg = paginate(rows, q);
      return sendJson(res, 200, { ok: true, tasks: pg.items, pagination: pg, statuses: TASK_STATUS_LABELS, timezone: OPS_TIMEZONE }), true;
    }
    if (method === 'POST' && !id) {
      const session = await requireInternal(req, res, 'tarefas:write'); if (!session) return true;
      return await createOpsTask(req, res, session, body), true;
    }
    const session = await requireInternal(req, res, method === 'GET' ? 'tarefas:read' : 'tarefas:write');
    if (!session) return true;
    const task = id ? await db.get('tasks', id).catch(() => null) : null;
    if (!task || !(await canSeeTask(session, task))) return sendError(res, 404, 'Tarefa não encontrada.'), true;
    if (method === 'GET' && !sub) {
      const [checklist, comments, attachments, deps, approvals, history, subtasks] = await Promise.all([
        db.list('task_checklist', { task_id: id }), db.list('task_comments', { task_id: id }),
        db.list('task_attachments', { task_id: id }), db.list('task_dependencies', { task_id: id }),
        db.list('task_approvals', { task_id: id }), db.list('task_history', { task_id: id }),
        db.list('tasks', { parent_task_id: id }),
      ]);
      const dependencies = [];
      for (const d of deps) { const dep = await db.get('tasks', d.depends_on_task_id).catch(() => null); dependencies.push({ ...d, task: dep ? decorateTask(dep) : null }); }
      return sendJson(res, 200, { ok: true, task: decorateTask(task), checklist, comments, attachments,
        dependencies, approvals, history: history.slice(0, 100), subtasks: subtasks.map(decorateTask) }), true;
    }
    if (method === 'PUT' && !sub) {
      const v = await validateTaskInput(session, body, task);
      if (v.error) return sendError(res, v.status || 400, v.error), true;
      if (v.patch.status && v.patch.status !== normTaskStatus(task.status)) {
        const chk = await checkStatusTransition(session, task, v.patch.status);
        if (chk.error) return sendError(res, chk.status || 409, chk.error), true;
        Object.assign(v.patch, chk.patch || {});
      }
      v.patch.version = (Number(task.version) || 1) + 1;
      v.patch.updated_at = new Date().toISOString();
      const updated = await db.update('tasks', id, v.patch);
      await opsHistory(session, 'editar_tarefa', id, updated.project_id, { fields: Object.keys(v.patch), version: v.patch.version });
      if (v.patch.assignee_id && v.patch.assignee_id !== task.assignee_id) await notifyUser(v.patch.assignee_id, 'tarefa_atribuida', 'Tarefa atribuída: ' + updated.title, id, updated.project_id,
        { company_id: updated.company_id || null, actor_id: actorOf(session).id, actor_type: actorOf(session).type, skip_actor: true });
      const oldDue = taskDueKey(task); const newDue = taskDueKey(updated);
      if (newDue !== oldDue) {
        await notifyMany([updated.assignee_id, ...(updated.participant_ids || [])], 'prazo_alterado',
          'Prazo alterado: ' + updated.title, id, updated.project_id,
          { company_id: updated.company_id || null, body: `Novo prazo: ${newDue || 'sem prazo'}.`,
            actor_id: actorOf(session).id, actor_type: actorOf(session).type, skip_actor: true });
      }
      return sendJson(res, 200, { ok: true, task: decorateTask(updated) }), true;
    }
    if (method === 'DELETE' && !sub) {
      const updated = await db.update('tasks', id, { archived_at: new Date().toISOString(), status: 'cancelada', updated_at: new Date().toISOString() });
      await opsHistory(session, 'arquivar_tarefa', id, task.project_id, {});
      return sendJson(res, 200, { ok: true, task: decorateTask(updated), archived: true }), true;
    }
    if (method === 'POST' && sub === 'status') return await updateOpsTaskStatus(req, res, session, task, body.status), true;
    if (method === 'POST' && sub === 'approval') {
      const action = String(body.action || '');
      if (!['approve', 'reject', 'request_changes'].includes(action)) return sendError(res, 400, 'action inválida (approve|reject|request_changes).'), true;
      const isApprover = session.isOwner || task.approver_id === session.user.id;
      if (!isApprover) return sendError(res, 403, 'Só o proprietário ou o aprovador definido pode aprovar.'), true;
      if (normTaskStatus(task.status) !== 'aguardando_aprovacao' && !task.requires_approval) {
        return sendError(res, 409, 'Tarefa não está aguardando aprovação.'), true;
      }
      const approval = await db.insert('task_approvals', { task_id: id, action,
        approver_id: actorOf(session).id, approver_type: actorOf(session).type,
        notes: body.notes || null, delivery_version: Number(task.version) || 1 });
      const newStatus = action === 'approve' ? 'aprovada' : (action === 'reject' ? 'em_andamento' : 'em_revisao');
      const updated = await db.update('tasks', id, { status: newStatus,
        approved_at: action === 'approve' ? new Date().toISOString() : task.approved_at || null,
        version: (Number(task.version) || 1) + 1, updated_at: new Date().toISOString() });
      await opsHistory(session, 'aprovacao_' + action, id, task.project_id, { notes: body.notes || null, delivery_version: approval.delivery_version });
      await notifyUser(task.assignee_id, 'aprovacao', `Aprovação (${action}): ${task.title}`, id, task.project_id, { company_id: task.company_id || null, actor_id: actorOf(session).id, actor_type: actorOf(session).type, skip_actor: true });
      return sendJson(res, 200, { ok: true, approval, task: decorateTask(updated) }), true;
    }
    if (sub === 'checklist') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, checklist: await db.list('task_checklist', { task_id: id }) }), true;
      if (method === 'POST' && !subId) {
        if (!String(body.title || '').trim()) return sendError(res, 400, 'title é obrigatório.'), true;
        const item = await db.insert('task_checklist', { task_id: id, title: String(body.title).trim(), done: Boolean(body.done), sort_order: Number(body.sort_order) || 0 });
        await opsHistory(session, 'checklist_adicionar', id, task.project_id, { item_id: item.id });
        return sendJson(res, 201, { ok: true, item }), true;
      }
      const item = subId ? await db.get('task_checklist', subId).catch(() => null) : null;
      if (!item || item.task_id !== id) return sendError(res, 404, 'Item não encontrado.'), true;
      if (method === 'PUT') {
        const patch = { updated_at: new Date().toISOString() };
        if (body.title !== undefined) patch.title = String(body.title || '').trim();
        if (body.done !== undefined) patch.done = Boolean(body.done);
        if (body.sort_order !== undefined) patch.sort_order = Number(body.sort_order) || 0;
        return sendJson(res, 200, { ok: true, item: await db.update('task_checklist', subId, patch) }), true;
      }
      if (method === 'DELETE') { await db.remove('task_checklist', subId); return sendJson(res, 200, { ok: true, deleted: true }), true; }
    }
    if (sub === 'comments') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, comments: await db.list('task_comments', { task_id: id }) }), true;
      if (method === 'POST' && !subId) {
        if (!String(body.body || '').trim()) return sendError(res, 400, 'body é obrigatório.'), true;
        const comment = await db.insert('task_comments', { task_id: id, body: String(body.body).trim(),
          author: actorOf(session).label, author_id: actorOf(session).id, author_type: actorOf(session).type, visibility: 'internal' });
        await opsHistory(session, 'comentar_tarefa', id, task.project_id, { comment_id: comment.id });
        await notifyMany([task.assignee_id, task.creator_id, ...(task.participant_ids || [])], 'novo_comentario',
          'Novo comentário: ' + task.title, id, task.project_id,
          { company_id: task.company_id || null, body: String(body.body).trim().slice(0, 200),
            actor_id: actorOf(session).id, actor_type: actorOf(session).type, skip_actor: true });
        return sendJson(res, 201, { ok: true, comment }), true;
      }
    }
    if (sub === 'attachments') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, attachments: await db.list('task_attachments', { task_id: id }) }), true;
      if (method === 'POST' && !subId) return await createAttachment(res, session, body, id, task.project_id), true;
      if (method === 'DELETE' && subId) {
        const att = await db.get('task_attachments', subId).catch(() => null);
        if (!att || att.task_id !== id) return sendError(res, 404, 'Anexo não encontrado.'), true;
        await db.remove('task_attachments', subId);
        return sendJson(res, 200, { ok: true, deleted: true }), true;
      }
    }
    if (sub === 'dependencies') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, dependencies: await db.list('task_dependencies', { task_id: id }) }), true;
      if (method === 'POST' && !subId) {
        const depId = body.depends_on_task_id;
        if (!depId || depId === id) return sendError(res, 400, 'depends_on_task_id inválido.'), true;
        const dep = await db.get('tasks', depId).catch(() => null);
        if (!dep || !(await canSeeTask(session, dep))) return sendError(res, 404, 'Tarefa dependente não encontrada.'), true;
        if (await wouldCreateCycle(id, depId)) return sendError(res, 409, 'Dependência circular não permitida.'), true;
        const existing = await db.list('task_dependencies', { task_id: id });
        if (existing.some((d) => d.depends_on_task_id === depId)) return sendError(res, 409, 'Dependência já existe.'), true;
        const dependency = await db.insert('task_dependencies', { task_id: id, depends_on_task_id: depId, created_by: actorOf(session).id });
        await opsHistory(session, 'dependencia_adicionar', id, task.project_id, { depends_on_task_id: depId });
        return sendJson(res, 201, { ok: true, dependency }), true;
      }
      if (method === 'DELETE' && subId) {
        const dep = await db.get('task_dependencies', subId).catch(() => null);
        if (!dep || dep.task_id !== id) return sendError(res, 404, 'Dependência não encontrada.'), true;
        await db.remove('task_dependencies', subId);
        return sendJson(res, 200, { ok: true, deleted: true }), true;
      }
    }
    if (sub === 'subtasks') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, subtasks: (await db.list('tasks', { parent_task_id: id })).map(decorateTask) }), true;
      if (method === 'POST') return await createOpsTask(req, res, session, { ...body, parent_task_id: id,
        project_id: body.project_id !== undefined ? body.project_id : task.project_id,
        company_id: body.company_id !== undefined ? body.company_id : task.company_id }), true;
    }
    if (sub === 'history' && method === 'GET') {
      return sendJson(res, 200, { ok: true, history: (await db.list('task_history', { task_id: id })).slice(0, 200) }), true;
    }
    return sendError(res, 404, 'Rota não encontrada.'), true;
  }
  return false;
}
async function checkStatusTransition(session, task, newStatus) {
  const patch = {};
  if (newStatus === 'em_andamento') {
    const blockers = await dependencyBlockers(task.id);
    if (blockers.length) return { error: 'Tarefa bloqueada por dependência(s) não concluída(s): ' + blockers.map((b) => b.title).join(', '), status: 409 };
  }
  if (newStatus === 'concluida' && task.requires_approval && normTaskStatus(task.status) !== 'aprovada' && !session.isOwner) {
    return { error: 'Tarefa exige aprovação antes de concluir. Mova para aguardando_aprovacao.', status: 409 };
  }
  if (newStatus === 'concluida') patch.completed_at = new Date().toISOString();
  if (newStatus !== 'concluida' && normTaskStatus(task.status) === 'concluida') patch.completed_at = null;
  return { patch };
}
async function updateOpsTaskStatus(req, res, session, task, rawStatus) {
  const status = normTaskStatus(rawStatus);
  if (!status) return sendError(res, 400, 'status inválido. Use: ' + TASK_STATUSES.join(', '));
  const chk = await checkStatusTransition(session, task, status);
  if (chk.error) return sendError(res, chk.status || 409, chk.error);
  const updated = await db.update('tasks', task.id, { status, ...(chk.patch || {}),
    version: (Number(task.version) || 1) + 1, updated_at: new Date().toISOString() });
  await opsHistory(session, 'mudar_status_tarefa', task.id, task.project_id, { from: normTaskStatus(task.status), to: status });
  const actor = actorOf(session);
  const opts = { company_id: task.company_id || null, actor_id: actor.id, actor_type: actor.type, skip_actor: true };
  if (status === 'aguardando_aprovacao') await notifyUser(task.approver_id || 'owner', 'aprovacao_pendente', 'Aprovação pendente: ' + task.title, task.id, task.project_id, opts);
  if (status === 'em_revisao') await notifyMany([task.approver_id || 'owner', task.creator_id], 'revisao_solicitada', 'Revisão solicitada: ' + task.title, task.id, task.project_id, opts);
  if (status === 'concluida') {
    let recipients = [task.creator_id, ...(task.participant_ids || [])];
    if (task.project_id) {
      const proj = await db.get('projects', task.project_id).catch(() => null);
      if (proj && proj.responsible_id) recipients.push(proj.responsible_id);
    }
    if (!recipients.filter(Boolean).length) recipients = ['owner'];
    await notifyMany(recipients, 'tarefa_concluida', 'Tarefa concluída: ' + task.title, task.id, task.project_id, opts);
  }
  return sendJson(res, 200, { ok: true, task: decorateTask(updated) });
}
async function createOpsTask(req, res, session, body) {
  if (!String(body.title || '').trim()) return sendError(res, 400, 'title é obrigatório.');
  const v = await validateTaskInput(session, body);
  if (v.error) return sendError(res, v.status || 400, v.error);
  const actor = actorOf(session);
  const task = await db.insert('tasks', { title: String(body.title).trim(),
    status: v.patch.status || 'pendente', priority: v.patch.priority || 'normal',
    description: v.patch.description || null, department_id: v.patch.department_id || null, department: v.patch.department || null,
    project_id: v.patch.project_id || null, company_id: v.patch.company_id || null,
    parent_task_id: v.patch.parent_task_id || null,
    assignee_id: v.patch.assignee_id !== undefined ? v.patch.assignee_id : (session.user ? session.user.id : null),
    assignee_type: 'human', participant_ids: v.patch.participant_ids || [], tags: v.patch.tags || [],
    start_date: v.patch.start_date || null, due_date: v.patch.due_date || null, due_at: v.patch.due_at || null, due_time: v.patch.due_time || null,
    result: v.patch.result || null, requires_approval: Boolean(v.patch.requires_approval),
    approver_id: v.patch.approver_id || null, visibility: 'internal', version: 1,
    creator_id: actor.id, creator_type: actor.type });
  await opsHistory(session, 'criar_tarefa', task.id, task.project_id, { title: task.title });
  if (task.assignee_id && task.assignee_id !== actor.id) await notifyUser(task.assignee_id, 'tarefa_atribuida', 'Nova tarefa: ' + task.title, task.id, task.project_id);
  return sendJson(res, 201, { ok: true, task: decorateTask(task) });
}
async function createAttachment(res, session, body, taskId, projectId) {
  const name = String(body.name || '').trim();
  if (!name) return sendError(res, 400, 'name é obrigatório.');
  const url = body.url ? String(body.url).trim() : null;
  if (url && !/^https?:\/\//i.test(url)) return sendError(res, 400, 'url do anexo tem de ser http(s).');
  if (!url && !body.note) return sendError(res, 400, 'Informe url do anexo (armazenamento de ficheiros chega numa etapa seguinte).');
  const att = await db.insert('task_attachments', { task_id: taskId || null, project_id: projectId || null,
    name, url, mime_type: body.mime_type || null,
    size_bytes: body.size_bytes ? Number(body.size_bytes) : null,
    uploaded_by: actorOf(session).id, uploaded_by_type: actorOf(session).type, visibility: 'internal' });
  await opsHistory(session, 'anexo_adicionar', taskId, projectId, { attachment_id: att.id, name });
  return sendJson(res, 201, { ok: true, attachment: att });
}

// Garante que um company_id pedido pertence à sessão do cliente.
function checkCompanyScope(session, companyId) {
  if (!companyId) return true;
  return session.company_id === companyId;
}

// Regista um lead respeitando dedupe (meta_lead_id, depois telefone, depois email),
// sempre dentro da mesma empresa. Devolve { lead } ou { duplicate: true, lead }.
async function insertLeadDeduped(companyId, lead) {
  const phoneNorm = normalizePhone(lead.phone);
  const emailNorm = String(lead.email || '').trim().toLowerCase();
  const existing = await db.list('leads', { company_id: companyId });
  for (const row of existing) {
    if (lead.meta_lead_id && row.meta_lead_id && row.meta_lead_id === lead.meta_lead_id) return { duplicate: true, lead: row };
    if (phoneNorm && normalizePhone(row.phone) && normalizePhone(row.phone) === phoneNorm) return { duplicate: true, lead: row };
    if (emailNorm && row.email && String(row.email).trim().toLowerCase() === emailNorm) return { duplicate: true, lead: row };
  }
  const created = await db.insert('leads', {
    company_id: companyId,
    name: lead.name || '',
    phone: cleanPhone(lead.phone) || lead.phone || '',
    email: emailNorm || lead.email || '',
    company_name: lead.company_name || lead.company || '',
    stage: STAGES.includes(lead.stage) ? lead.stage : 'novo',
    source: lead.source || 'meta_ads',
    value_cents: leadValueCents(lead),
    assigned_to: lead.assigned_to || null,
    created_at: lead.created_at || undefined,
    meta_lead_id: lead.meta_lead_id || null,
    meta_campaign_id: lead.meta_campaign_id || lead.campaign_id || null,
    meta_campaign_name: lead.meta_campaign_name || lead.campaign_name || null,
    campaign: lead.campaign || null,
    adset: lead.adset || null,
    ad: lead.ad || null,
    lead_date: lead.lead_date || null,
    notes: lead.notes || '',
    custom_fields: lead.custom_fields || {},
  });
  return { duplicate: false, lead: created };
}

function publicCompany(c) {
  if (!c) return null;
  const { ...rest } = c;
  return rest;
}

// Etiqueta do estado da ligação Meta, como no WorkHub do Muse (pt-BR).
function metaLabel(cfg) {
  if (!cfg) return 'Meta por ligar';
  const s = String(cfg.status || '').trim().toLowerCase();
  if (s === 'connected' || s === 'pronta' || s === 'pronta_para_receber' || s === 'pronta para receber') return 'Meta pronta para receber';
  if (s === 'awaiting' || s === 'aguardar' || s === 'a aguardar o serviço externo') return 'Meta a aguardar serviço';
  if (s === 'por_ligar' || s === 'por ligar' || s === 'not_connected') return 'Meta por ligar';
  return cfg.status;
}
// Resumo de uma empresa para o Painel da Worklab: leads, Meta e acesso.
async function ownerCompanySummaries(companies, allLeads) {
  const leads = allLeads || await db.list('leads');
  const out = [];
  for (const c of companies) {
    const cfg = await db.findOne('meta_configs', { company_id: c.id }).catch(() => null);
    const access = await db.getCompanyAccess(c.id).catch(() => null);
    out.push({
      id: c.id, name: c.name, contact_name: c.contact_name || '', email: c.email || '',
      status: c.status || 'active',
      status_reason: c.status_reason || null, status_reason_at: c.status_reason_at || null,
      leads_count: leads.filter((l) => l.company_id === c.id).length,
      // Valores reais por lead (value_cents): em aberto = etapas abertas,
      // ganhos = vendas realizadas.
      open_value_cents: leads.filter((l) => l.company_id === c.id && !['venda_realizada', 'perdido'].includes(l.stage || 'novo')).reduce((t, l) => t + (Number(l.value_cents) || 0), 0),
      won_value_cents: leads.filter((l) => l.company_id === c.id && l.stage === 'venda_realizada').reduce((t, l) => t + (Number(l.value_cents) || 0), 0),
      meta_status: cfg ? (cfg.status || 'connected') : null,
      meta_label: metaLabel(cfg),
      access_active: Boolean(access && access.active),
      access_label: !access ? 'Acesso por definir' : (access.active ? 'Acesso ativo' : 'Acesso inativo'),
    });
  }
  return out;
}
// Texto curto de um registo de auditoria, a partir dos detalhes guardados.
function auditDetail(a) {
  const d = a.details || {};
  if (typeof d === 'string') return d;
  if (d.name) return String(d.name);
  if (d.email) return String(d.email);
  const keys = Object.keys(d);
  if (!keys.length) return '';
  return keys.map((k) => k + ': ' + d[k]).join(' · ');
}

// --- Meta OAuth: encriptação do token, Graph API, insights e sync ---------
function metaAppConfigured() {
  return Boolean(process.env.META_APP_ID && process.env.META_APP_SECRET);
}
function metaRedirectUri() {
  // Tem de ser EXATAMENTE o URI registado no Meta for Developers
  // (Facebook Login > Valid OAuth Redirect URIs).
  if (process.env.META_REDIRECT_URI) return process.env.META_REDIRECT_URI;
  const base = (process.env.BASE_URL || '').replace(/\/$/, '');
  if (base) return base + '/api/crm/meta/oauth/callback';
  return '/api/crm/meta/oauth/callback'; // só para testes locais sem BASE_URL
}
function metaTokenKey() {
  if (process.env.META_TOKEN_KEY && /^[0-9a-f]{64}$/i.test(String(process.env.META_TOKEN_KEY).trim())) {
    return Buffer.from(String(process.env.META_TOKEN_KEY).trim(), 'hex');
  }
  // Sem META_TOKEN_KEY: deriva uma chave do SESSION_SECRET (não ideal, mas
  // mantém o token encriptado em repouso; define META_TOKEN_KEY em produção).
  return crypto.scryptSync(String(SESSION_SECRET || 'workhub-dev'), 'workhub-meta-token', 32);
}
function encryptMetaToken(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', metaTokenKey(), iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}
function decryptMetaToken(enc) {
  const buf = Buffer.from(String(enc), 'base64');
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const ct = buf.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', metaTokenKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}
// Limite de tempo para uma chamada ao Meta: sem isto, um endpoint lento
// do Meta deixava o pedido pendurado (o "Guardar seleção" chegou a ficar
// 30 s sem resposta num teste). Rejeita com a mensagem dada, sem cancelar
// o trabalho do servidor.
function withTimeout(promise, ms, message) {
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message || ('Tempo esgotado ao fim de ' + ms + ' ms.'))), ms);
  });
  return Promise.race([promise, timeout]).finally(() => { if (timer) clearTimeout(timer); });
}
async function graphGet(path, token, params) {
  const qs = new URLSearchParams({ access_token: token, ...(params || {}) });
  const res = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + path + '?' + qs.toString());
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = (data && data.error) || {};
    const err = new Error(e.message || ('Erro do Meta (HTTP ' + res.status + ')'));
    err.metaCode = e.code; err.metaSubcode = e.error_subcode;
    throw err;
  }
  return data;
}
async function graphPost(path, token, params) {
  const body = new URLSearchParams({ access_token: token, ...(params || {}) });
  const res = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + path, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = (data && data.error) || {};
    const err = new Error(e.message || ('Erro do Meta (HTTP ' + res.status + ')'));
    err.metaCode = e.code; err.metaSubcode = e.error_subcode;
    throw err;
  }
  return data;
}
// POST JSON à Graph API (o envio do WhatsApp e o pedido do código precisam
// de corpo JSON, ao contrário do graphPost, que usa form-urlencoded).
async function waPostJson(path, token, body) {
  const res = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = (data && data.error) || {};
    const err = new Error(e.message || ('Erro do Meta (HTTP ' + res.status + ')'));
    err.metaCode = e.code; err.metaSubcode = e.error_subcode;
    throw err;
  }
  return data;
}
async function getMetaToken(companyId) {
  const row = await db.findOne('meta_oauth_tokens', { company_id: companyId }).catch(() => null);
  if (!row || !row.access_token_encrypted) return null;
  try {
    return { ...row, access_token: decryptMetaToken(row.access_token_encrypted) };
  } catch { return null; }
}
async function storeMetaToken(companyId, token, expiresInSeconds, fbUser) {
  // Se a nova expiração for desconhecida, mantém a que já estava guardada
  // em vez de a apagar (um token antigo sem data não deve ficar "sem validade").
  let expiresAt = expiresInSeconds ? new Date(Date.now() + Number(expiresInSeconds) * 1000).toISOString() : null;
  if (!expiresAt) {
    const existing = await db.findOne('meta_oauth_tokens', { company_id: companyId }).catch(() => null);
    if (existing && existing.token_expires_at) expiresAt = existing.token_expires_at;
  }
  return db.upsert('meta_oauth_tokens', 'company_id', {
    company_id: companyId,
    access_token_encrypted: encryptMetaToken(token),
    token_expires_at: expiresAt,
    scopes: META_SCOPES.join(','),
    facebook_user_id: (fbUser && fbUser.id) || null,
    facebook_user_name: (fbUser && fbUser.name) || null,
    updated_at: new Date().toISOString(),
  });
}
// Troca o token curto por um de longa duração (~60 dias) e renova-o quando
// faltar menos de 7 dias para expirar. Quando não há data de expiração
// guardada (tokens antigos), o token é usado como está — NÃO se tenta a
// troca em cada chamada: uma troca falhada não pode invalidar o token atual.
async function ensureFreshMetaToken(companyId) {
  const tok = await getMetaToken(companyId);
  if (!tok) return null;
  const exp = tok.token_expires_at ? new Date(tok.token_expires_at) : null;
  if (!exp) return tok;
  if (exp.getTime() - Date.now() > 7 * 24 * 60 * 60 * 1000) return tok;
  try {
    const qs = new URLSearchParams({
      grant_type: 'fb_exchange_token', client_id: process.env.META_APP_ID,
      client_secret: process.env.META_APP_SECRET, fb_exchange_token: tok.access_token,
    });
    const res = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + '/oauth/access_token?' + qs.toString());
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.access_token) {
      await storeMetaToken(companyId, data.access_token, data.expires_in, { id: tok.facebook_user_id, name: tok.facebook_user_name });
      return { ...tok, access_token: data.access_token };
    }
  } catch (e) { console.error('[meta] renovação do token falhou:', e.message); }
  return tok; // usa o token atual enquanto for válido
}
// Token da Página (obrigatório para ler formulários e leads do Meta).
// Primeiro procura o token guardado no login; se não houver, vai buscá-lo
// a /me/accounts com o token do utilizador e guarda-o para as próximas vezes.
async function getPageToken(companyId, pageId, userToken) {
  if (!pageId) return null;
  const rows = await db.list('meta_page_tokens', { company_id: companyId }).catch(() => []);
  const row = rows.find((t) => String(t.page_id) === String(pageId));
  if (row && row.access_token_encrypted) {
    try { return decryptMetaToken(row.access_token_encrypted); } catch { /* cai para o /me/accounts abaixo */ }
  }
  if (!userToken) return null;
  try {
    const pages = await graphGet('/me/accounts', userToken, { fields: 'id,name,access_token', limit: 50 });
    for (const p of (pages.data || [])) {
      if (!p.access_token) continue;
      const ex = rows.find((t) => String(t.page_id) === String(p.id));
      if (ex) await db.update('meta_page_tokens', ex.id, { access_token_encrypted: encryptMetaToken(p.access_token), page_name: p.name }).catch(() => {});
      else await db.insert('meta_page_tokens', { company_id: companyId, page_id: p.id, page_name: p.name, access_token_encrypted: encryptMetaToken(p.access_token) }).catch(() => {});
      if (String(p.id) === String(pageId)) return p.access_token;
    }
  } catch (e) { console.error('[meta] listar Páginas para token falhou:', e.message); }
  return null;
}

// --- WhatsApp Business: definições, token, janela de 24 h e conversas -----
function whatsappRedirectUri() {
  // Tem de ser EXATAMENTE o URI registado no Meta for Developers
  // (Facebook Login > Valid OAuth Redirect URIs), como o do Meta Ads.
  if (process.env.WHATSAPP_REDIRECT_URI) return process.env.WHATSAPP_REDIRECT_URI;
  const base = (process.env.BASE_URL || '').replace(/\/$/, '');
  if (base) return base + '/api/crm/whatsapp/oauth/callback';
  return '/api/crm/whatsapp/oauth/callback'; // só para testes locais sem BASE_URL
}
function whatsappVerifyToken() {
  // Token de verificação do webhook do WhatsApp; se não existir, usa o do
  // webhook do Meta (META_WEBHOOK_VERIFY_TOKEN) — o mesmo valor serve para
  // os dois webhooks no painel do Meta.
  return process.env.WHATSAPP_WEBHOOK_VERIFY_TOKEN || process.env.META_WEBHOOK_VERIFY_TOKEN || null;
}
// Devolve as definições do WhatsApp SEM o token (nunca vai para o frontend).
function publicWhatsAppSettings(s) {
  if (!s) return null;
  const { system_user_token_encrypted, ...rest } = s;
  return { ...rest, token_saved: Boolean(system_user_token_encrypted) };
}
async function getWhatsAppSettings(companyId) {
  return db.findOne('whatsapp_settings', { company_id: companyId }).catch(() => null);
}
async function getWhatsAppToken(companyId) {
  const s = await getWhatsAppSettings(companyId);
  if (!s || !s.system_user_token_encrypted) return null;
  try { return decryptMetaToken(s.system_user_token_encrypted); } catch { return null; }
}
// Janela de 24 h do Meta: aberta enquanto não passaram 24 h desde a última
// mensagem do cliente nesta conversa.
function waWindowOpen(conv) {
  if (!conv || !conv.last_customer_message_at) return false;
  return Date.now() - new Date(conv.last_customer_message_at).getTime() < WA_WINDOW_MS;
}
function waWindowUntil(conv) {
  if (!conv || !conv.last_customer_message_at) return null;
  return new Date(new Date(conv.last_customer_message_at).getTime() + WA_WINDOW_MS).toISOString();
}
// Texto de uma mensagem recebida pelo webhook (só texto chega completo;
// imagem/áudio/vídeo/documento chegam como registo com a legenda).
function waInboundText(msg) {
  if (!msg) return '';
  if (msg.type === 'text' && msg.text) return msg.text.body || '';
  if (msg.type === 'image') return '[Imagem]' + (msg.image && msg.image.caption ? ' — ' + msg.image.caption : '');
  if (msg.type === 'audio') return '[Áudio]';
  if (msg.type === 'video') return '[Vídeo]' + (msg.video && msg.video.caption ? ' — ' + msg.video.caption : '');
  if (msg.type === 'document') return '[Documento]' + (msg.document && msg.document.caption ? ' — ' + msg.document.caption : '');
  if (msg.type === 'sticker') return '[Sticker]';
  if (msg.type === 'location') return '[Localização]';
  if (msg.type === 'contacts') return '[Contacto]';
  if (msg.type === 'reaction') return '[Reação]';
  return '[' + (msg.type || 'mensagem') + ']';
}
// Encontra a conversa pelo telefone (normalizado) ou cria-a, ligando-a ao
// lead com o mesmo telefone quando existir.
async function findOrCreateWaConversation(companyId, phoneRaw, contactName) {
  const phone = cleanPhone(phoneRaw);
  const phoneNorm = normalizePhone(phoneRaw);
  const convs = await db.list('whatsapp_conversations', { company_id: companyId });
  const conv = phoneNorm ? convs.find((c) => normalizePhone(c.phone) === phoneNorm) : null;
  if (conv) {
    if (contactName && !conv.contact_name) await db.update('whatsapp_conversations', conv.id, { contact_name: contactName }).catch(() => {});
    return conv;
  }
  let leadId = null;
  if (phoneNorm) {
    const leads = await db.list('leads', { company_id: companyId });
    const lead = leads.find((l) => normalizePhone(l.phone) === phoneNorm);
    if (lead) leadId = lead.id;
  }
  return db.insert('whatsapp_conversations', {
    company_id: companyId, lead_id: leadId,
    contact_name: contactName || '', phone, wa_id: phoneRaw || phone,
    last_customer_message_at: null, unread_count: 0,
  });
}
// Resposta de erro do Meta com a causa real, em vez de dizer "expirou"
// para tudo. Só o código 190 com subcódigo de token expirado/inválido
// (463/467) é "ligação expirada"; o resto diz o que falhou de facto.
function metaErrorResponse(res, e, context) {
  // Mantém o 401 quando a ligação expirou de facto (o frontend e os
  // testes anteriores contam com ele); o resto é 502 com a causa real.
  if (e && e.metaCode === 190) {
    const msg = String(e.message || '');
    if (e.metaSubcode === 463 || e.metaSubcode === 467 || /expir/i.test(msg)) {
      return sendError(res, 401, 'A ligação ao Facebook expirou. Volta a ligar.');
    }
    if (!/Page access token/i.test(msg)) {
      return sendError(res, 401, 'A ligação ao Facebook falhou (' + msg + '). Volta a ligar.');
    }
  }
  return sendError(res, 502, metaErrorText(e, context));
}
// Mesma mensagem que metaErrorResponse, mas como texto (para usar dentro
// de respostas 200, por exemplo na sincronização, onde um erro do Meta a
// ler os leads não pode aparecer como "0 leads" sem explicação).
function metaErrorText(e, context) {
  if (e && e.metaCode === 190) {
    const msg = String(e.message || '');
    if (e.metaSubcode === 463 || e.metaSubcode === 467 || /expir/i.test(msg)) {
      return 'A ligação ao Facebook expirou. Volta a ligar.';
    }
    if (/Page access token/i.test(msg)) {
      return 'O Facebook exige o token da Página para esta operação. Desliga e volta a ligar o Facebook para renovar os tokens da Página.';
    }
    return 'A ligação ao Facebook falhou (' + msg + '). Volta a ligar.';
  }
  if (e && (e.metaCode === 200 || e.metaCode === 10)) {
    return 'O Facebook não autorizou esta operação. Verifica se a permissão leads_retrieval (e ads_read) foi aprovada na app do Meta e aceite ao ligar o Facebook.';
  }
  if (e && e.metaCode === 100) {
    return 'O Facebook recusou o pedido: ' + (e.message || 'pedido inválido.');
  }
  return (context || 'Erro do Meta') + ': ' + ((e && e.message) || 'erro desconhecido.');
}
function normalizeAdAccountId(raw) {
  if (!raw) return null;
  return String(raw).replace(/^act_/, '').trim();
}
function leadActionsValue(actions) {
  if (!Array.isArray(actions)) return 0;
  const lead = actions.find((a) => a.action_type === 'lead');
  return lead ? Number(lead.value) || 0 : 0;
}
// Lê os insights do Meta (conta + campanhas). Com cache de 60 s: chamadas
// seguidas devolvem os dados guardados e dizem de quando são.
async function fetchMetaInsights(companyId, cfg, opts) {
  const force = Boolean(opts && opts.force);
  const cached = insightsCache.get(companyId);
  if (!force && cached && Date.now() - cached.at < META_INSIGHTS_MIN_INTERVAL_MS) {
    return { ...cached.data, live: false, cached: true };
  }
  const tok = await ensureFreshMetaToken(companyId);
  const accountId = cfg && normalizeAdAccountId(cfg.ad_account_id);
  // Campanha escolhida (se houver): o relatório mostra só esta campanha.
  // Sem campanha escolhida (ligações antigas), mostra todas, como antes.
  const selectedCampaignId = cfg && cfg.campaign_id ? String(cfg.campaign_id) : null;
  const selectedCampaignName = cfg && cfg.campaign_name ? String(cfg.campaign_name) : null;
  // Sem token ou sem conta de anúncios: devolve os dados guardados
  // na última sincronização ao vivo (meta_campaigns) e diz que não é ao vivo.
  if (!tok || !accountId) {
    const allStored = await db.list('meta_campaigns', { company_id: companyId });
    const stored = selectedCampaignId
      ? allStored.filter((c) => String(c.meta_campaign_id || c.id) === selectedCampaignId)
      : allStored;
    const leads = await db.list('leads', { company_id: companyId });
    const metaLeads = leads.filter((l) => l.source === 'meta_ads' && (!selectedCampaignId || String(l.meta_campaign_id || '') === selectedCampaignId));
    const spend = stored.reduce((t, c) => t + (Number(c.spend) || 0), 0);
    const impressions = stored.reduce((t, c) => t + (Number(c.impressions) || 0), 0);
    const clicks = stored.reduce((t, c) => t + (Number(c.clicks) || 0), 0);
    const reach = stored.reduce((t, c) => t + (Number(c.reach) || 0), 0);
    const storedLeads = stored.reduce((t, c) => t + (Number(c.leads_count) || 0), 0);
    const totalLeads = Math.max(metaLeads.length, storedLeads);
    const data = {
      source: 'stored', live: false, cached: false,
      fetched_at: new Date().toISOString(),
      selected_campaign: selectedCampaignId ? { id: selectedCampaignId, name: selectedCampaignName } : null,
      account: {
        spend, impressions, reach, clicks,
        ctr: impressions > 0 ? (clicks / impressions) * 100 : null,
        cpm: impressions > 0 && spend > 0 ? (spend / impressions) * 1000 : null,
        leads: totalLeads,
        cost_per_lead: totalLeads > 0 && spend > 0 ? spend / totalLeads : null,
      },
      campaigns: stored.map((c) => ({
        id: c.meta_campaign_id || c.id, name: c.name, status: c.status || null,
        spend: Number(c.spend) || 0, impressions: Number(c.impressions) || 0,
        reach: Number(c.reach) || 0, clicks: Number(c.clicks) || 0,
        leads: Number(c.leads_count) || 0,
        ctr: Number(c.impressions) > 0 ? (Number(c.clicks) / Number(c.impressions)) * 100 : null,
        cpm: Number(c.impressions) > 0 && Number(c.spend) > 0 ? (Number(c.spend) / Number(c.impressions)) * 1000 : null,
        cost_per_lead: Number(c.leads_count) > 0 && Number(c.spend) > 0 ? Number(c.spend) / Number(c.leads_count) : null,
      })),
    };
    insightsCache.set(companyId, { at: Date.now(), data });
    return { ...data, cached: false };
  }
  const fields = 'spend,impressions,reach,clicks,ctr,cpm,actions';
  // Com campanha escolhida: lê só os insights dessa campanha
  // (/{campaign_id}/insights), e não os da conta toda.
  let acc = {}, campRows = [], campaignMeta = null;
  if (selectedCampaignId) {
    const campInsights = await graphGet('/' + selectedCampaignId + '/insights', tok.access_token, { fields, date_preset: 'last_30d' });
    acc = (campInsights.data && campInsights.data[0]) || {};
    try { campaignMeta = await graphGet('/' + selectedCampaignId, tok.access_token, { fields: 'id,name,status,effective_status' }); } catch { campaignMeta = null; }
    campRows = [{ campaign_id: selectedCampaignId, campaign_name: (campaignMeta && campaignMeta.name) || selectedCampaignName || 'Sem nome', ...acc }];
  } else {
    const accountData = await graphGet('/act_' + accountId + '/insights', tok.access_token, { fields, date_preset: 'last_30d', level: 'account' });
    const campData = await graphGet('/act_' + accountId + '/insights', tok.access_token, { fields: 'campaign_id,campaign_name,' + fields, date_preset: 'last_30d', level: 'campaign', limit: 50 });
    acc = (accountData.data && accountData.data[0]) || {};
    campRows = campData.data || [];
  }
  const leads = await db.list('leads', { company_id: companyId });
  const metaLeads = leads.filter((l) => l.source === 'meta_ads' && (!selectedCampaignId || String(l.meta_campaign_id || '') === selectedCampaignId));
  const campaigns = [];
  for (const row of campRows) {
    const campLeads = leadActionsValue(row.actions) || (selectedCampaignId ? metaLeads.length : 0);
    const camp = {
      id: row.campaign_id || null, name: row.campaign_name || 'Sem nome',
      status: (campaignMeta && (campaignMeta.effective_status || campaignMeta.status)) || null,
      spend: Number(row.spend) || 0, impressions: Number(row.impressions) || 0,
      reach: Number(row.reach) || 0, clicks: Number(row.clicks) || 0,
      leads: campLeads,
      ctr: row.ctr != null ? Number(row.ctr) : null,
      cpm: row.cpm != null ? Number(row.cpm) : null,
      cost_per_lead: campLeads > 0 && Number(row.spend) > 0 ? Number(row.spend) / campLeads : null,
    };
    campaigns.push(camp);
    // Guarda os números no CRM para o relatório continuar a funcionar
    // mesmo sem token (e para o Painel/Relatórios usarem valores reais).
    const existing = camp.id
      ? (await db.list('meta_campaigns', { company_id: companyId })).find((c) => c.meta_campaign_id === camp.id)
      : null;
    if (existing) {
      await db.update('meta_campaigns', existing.id, {
        spend: camp.spend, impressions: camp.impressions, reach: camp.reach,
        clicks: camp.clicks, leads_count: camp.leads, status: camp.status,
        updated_at: new Date().toISOString(),
      });
    } else {
      await db.insert('meta_campaigns', {
        company_id: companyId, name: camp.name, meta_campaign_id: camp.id,
        spend: camp.spend, impressions: camp.impressions, reach: camp.reach,
        clicks: camp.clicks, leads_count: camp.leads, status: camp.status,
      });
    }
  }
  const spend = Number(acc.spend) || 0;
  const impressions = Number(acc.impressions) || 0;
  const clicks = Number(acc.clicks) || 0;
  const totalCampaignLeads = leadActionsValue(acc.actions) || metaLeads.length;
  const data = {
    source: 'meta', live: true, cached: false,
    fetched_at: new Date().toISOString(),
    selected_campaign: selectedCampaignId ? { id: selectedCampaignId, name: selectedCampaignName || (campaigns[0] && campaigns[0].name) || null } : null,
    account: {
      spend, impressions, reach: Number(acc.reach) || 0, clicks,
      ctr: acc.ctr != null ? Number(acc.ctr) : (impressions > 0 ? (clicks / impressions) * 100 : null),
      cpm: acc.cpm != null ? Number(acc.cpm) : null,
      leads: totalCampaignLeads,
      cost_per_lead: totalCampaignLeads > 0 && spend > 0 ? spend / totalCampaignLeads : null,
    },
    campaigns,
  };
  insightsCache.set(companyId, { at: Date.now(), data });
  return data;
}
// Mapeia field_data de um lead do Meta (GET /{leadgen_id}) para o CRM.
// Tolerante aos nomes dos campos: o formulário pode usar perguntas
// personalizadas em português ("nome", "telefone", "qual o seu nome?"...),
// e não só os nomes padrão do Meta (full_name, phone_number). Por isso
// normaliza cada nome (minúsculas, sem acentos) e procura por palavras
// (nome, telefone/celular/whatsapp, email, empresa) em vez de só igualdade
// exata. Os campos que não são nome/telefone/email/empresa vão para
// custom_fields, como antes.
function normalizeFieldKey(k) {
  return String(k || '').toLowerCase()
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
}
function mapMetaLeadFields(fieldData, extra) {
  const byName = {};
  for (const f of (fieldData || [])) {
    const key = normalizeFieldKey(f.name);
    if (!key) continue;
    const v = Array.isArray(f.values) ? f.values[0] : (f.values || '');
    if (!(key in byName)) byName[key] = v;
  }
  const findField = (tests) => {
    for (const t of tests) {
      for (const k of Object.keys(byName)) {
        if (t(k) && byName[k] !== undefined && String(byName[k]).trim() !== '') return String(byName[k]);
      }
    }
    return '';
  };
  // Nome: primeiro os nomes exatos/padrão; depois qualquer campo com
  // "nome" que não seja o nome de outra pessoa ("nome do amor", "nome do
  // noivo/noiva" são do parceiro, não do lead).
  const name = findField([
    (k) => ['full_name', 'name', 'nome', 'nome_completo'].includes(k),
    (k) => k.startsWith('nome') && !k.includes('amor') && !k.includes('noivo') && !k.includes('noiva'),
    (k) => k.includes('nome') && !k.includes('amor') && !k.includes('noivo') && !k.includes('noiva'),
  ]);
  const phone = findField([
    (k) => ['phone_number', 'phone', 'telefone', 'celular', 'whatsapp'].includes(k),
    (k) => k.includes('telefone') || k.includes('celular') || k.includes('whatsapp') || k.includes('phone'),
  ]);
  const email = findField([
    (k) => ['email', 'e_mail'].includes(k),
    (k) => k.includes('email') || k.includes('e_mail'),
  ]);
  const companyName = findField([
    (k) => ['company_name', 'company', 'empresa'].includes(k),
    (k) => k.includes('empresa') || k.includes('company'),
  ]);
  const custom = {};
  for (const [k, v] of Object.entries(byName)) {
    if (!['full_name', 'name', 'nome', 'nome_completo', 'phone_number', 'phone', 'telefone', 'celular', 'whatsapp', 'email', 'e_mail', 'company_name', 'company', 'empresa'].includes(k)) custom[k] = v;
  }
  return {
    name, phone, email,
    company_name: companyName,
    custom_fields: custom,
    ...(extra || {}),
  };
}
// Puxa os leads do formulário escolhido (GET /{form_id}/leads) e importa os novos.
async function syncMetaFormLeads(companyId, cfg, tok) {
  if (!cfg || !cfg.form_id || !tok) return { imported: 0, duplicates: 0, invalid: 0, skipped_other_campaign: 0, received: 0 };
  // Ler os leads do formulário também exige o token da Página.
  const pageToken = cfg.page_id ? await getPageToken(companyId, cfg.page_id, tok.access_token) : null;
  const data = await graphGet('/' + cfg.form_id + '/leads', pageToken || tok.access_token, { fields: 'created_time,field_data,ad_id,adset_id,campaign_id', limit: 100 });
  const campNames = {};
  try {
    const ins = await fetchMetaInsights(companyId, cfg, { force: false });
    for (const c of (ins.campaigns || [])) if (c.id) campNames[c.id] = c.name;
  } catch { /* o nome da campanha é opcional */ }
  let imported = 0, duplicates = 0, invalid = 0, skippedOtherCampaign = 0;
  for (const row of (data.data || [])) {
    // Com campanha escolhida, só importam os leads dessa campanha:
    // o formulário é partilhado por várias campanhas.
    if (cfg.campaign_id && row.campaign_id && String(row.campaign_id) !== String(cfg.campaign_id)) { skippedOtherCampaign++; continue; }
    const mapped = mapMetaLeadFields(row.field_data, {
      meta_lead_id: row.id || null,
      meta_campaign_id: row.campaign_id || null,
      meta_campaign_name: (row.campaign_id && campNames[row.campaign_id]) || null,
      campaign: (row.campaign_id && campNames[row.campaign_id]) || null,
      adset: row.adset_id || null, ad: row.ad_id || null,
      lead_date: row.created_time || null, source: 'meta_ads',
    });
    if (!mapped.name && !mapped.phone && !mapped.email) { invalid++; continue; }
    const r = await insertLeadDeduped(companyId, mapped);
    if (r.duplicate) duplicates++; else imported++;
  }
  return { imported, duplicates, invalid, skipped_other_campaign: skippedOtherCampaign, received: (data.data || []).length };
}

// --- Contrato da API do dono (como no WorkHub do Muse) ----------------------
// Financeiro e contratos aceitam/devolvem valores em R$ (amount), type
// receita/despesa, date (vencimento), company (empresa) e contract_id.
// Os campos antigos (amount_cents/kind/due_date/company_id/title/value_cents)
// são mantidos na resposta por compatibilidade.
function toCents(amount) {
  const n = Number(String(amount == null ? '' : amount).replace(',', '.'));
  return Number.isFinite(n) ? Math.round(n * 100) : NaN;
}
// Valor do lead: body.value (R$) ou body.value_cents. Nunca inventa: sem valor -> 0.
function leadValueCents(body) {
  if (body == null) return 0;
  if (body.value_cents !== undefined && body.value_cents !== null && body.value_cents !== '') return Math.max(0, Math.round(Number(body.value_cents)) || 0);
  if (body.value !== undefined && body.value !== null && body.value !== '') { const c = toCents(body.value); return Number.isFinite(c) ? Math.max(0, c) : 0; }
  return 0;
}
function publicLead(l) {
  if (!l) return null;
  const cents = Number(l.value_cents) || 0;
  return { ...l, value_cents: cents, value: cents / 100 };
}
function mapContractStatus(s) {
  const v = String(s || '').trim().toLowerCase();
  if (['active', 'ativo', 'activa', 'ativa'].includes(v)) return 'active';
  if (['paused', 'pausado', 'pausa'].includes(v)) return 'paused';
  if (['closed', 'encerrado', 'terminado', 'fechado'].includes(v)) return 'closed';
  return null;
}
async function resolveCompanyId(company) {
  if (!company) return null;
  const byId = await db.get('companies', String(company)).catch(() => null);
  if (byId) return byId.id;
  const all = await db.list('companies');
  const byName = all.find((c) => String(c.name || '').trim().toLowerCase() === String(company).trim().toLowerCase());
  return byName ? byName.id : null;
}
function enrichFinanceEntry(e, companiesById, contractsById) {
  const cents = Number(e.amount_cents) || 0;
  const contract = e.contract_id ? contractsById[e.contract_id] : null;
  const company = e.company_id ? companiesById[e.company_id] : (contract && contract.company_id ? companiesById[contract.company_id] : null);
  return {
    ...e,
    amount: cents / 100,
    type: e.kind === 'payable' ? 'despesa' : 'receita',
    date: e.due_date || null,
    company: company ? company.name : null,
    company_name: company ? company.name : null,
    contract_name: contract ? (contract.title || null) : null,
    contract_id: e.contract_id || null,
  };
}
function enrichContract(c, companiesById) {
  const company = c.company_id ? companiesById[c.company_id] : null;
  return {
    ...c,
    company: company ? company.name : null,
    company_name: company ? company.name : null,
    company_id: c.company_id || null,
    service: c.title || null,
    amount: (Number(c.value_cents) || 0) / 100,
    start_date: c.start_date || null,
    months: c.months != null ? Number(c.months) : null,
    notes: c.notes || null,
    status: c.status || 'active',
  };
}

// ---------------------------------------------------------------------------
// Templates de projeto (tarefas padrão por tipo de serviço)
// ---------------------------------------------------------------------------
const PROJECT_TEMPLATES = {
  trafego: ['Briefing e acesso às contas de anúncios', 'Configurar pixel / API de conversões', 'Definir públicos e segmentação', 'Criar criativos e copies', 'Subir campanhas e revisar', 'Acompanhar primeiros resultados e otimizar', 'Relatório semanal de performance'],
  social: ['Briefing de conteúdo e tom de voz', 'Planejar calendário do mês', 'Produzir artes e legendas', 'Agendar publicações', 'Responder comentários e mensagens', 'Relatório mensal de engajamento'],
  landing: ['Briefing e objetivo da página', 'Criar wireframe e copy', 'Desenvolver a landing page', 'Configurar formulário e integrações', 'Testar em mobile e desktop', 'Publicar e acompanhar conversões'],
  audiovisual: ['Briefing e roteiro', 'Planejar gravação / captação', 'Gravar e captar imagens', 'Editar vídeo', 'Revisar com o cliente', 'Entregar arquivos finais'],
};

// ---------------------------------------------------------------------------
// Seed demo (só quando o banco/arquivo está vazio e SEED_DEMO != "false")
// Nomes claramente fictícios/exemplo. Nenhum dado real de cliente.
// ---------------------------------------------------------------------------
async function seedDemoIfEmpty() {
  if (!SEED_DEMO) return;
  const companies = await db.list('companies');
  if (companies.length > 0) return;
  await seedDemoCompanies();
}

// Cria as 3 empresas demo, uma a uma, sem duplicar: se uma demo já existir
// (pelo e-mail), ela é ignorada e as outras são criadas. Nunca apaga nada.
async function seedDemoCompanies() {
  const created = [], existing = [];
  console.log('[seed] Criando empresas demo...');

  async function makeCompany(name, contactName, email, code) {
    const company = await db.insert('companies', { name, contact_name: contactName, email, status: 'active' });
    await db.setCompanyAccess(company.id, { email, code_hash: hashSecret(code), active: true });
    return company;
  }
  async function makeLead(companyId, data) {
    return db.insert('leads', {
      company_id: companyId, stage: 'novo', source: 'manual',
      custom_fields: {}, ...data,
    });
  }
  const demoNames = {
    imoveis: ['Mariana Lopes', 'Rafael Duarte', 'Camila Ferreira', 'Bruno Almeida', 'Patrícia Ramos', 'Diego Cardoso', 'Fernanda Rocha', 'Lucas Teixeira', 'Beatriz Nogueira'],
    petshop: ['Ana Souza', 'Carlos Mendes', 'Juliana Castro', 'Pedro Henrique', 'Larissa Vieira', 'Thiago Barbosa', 'Renata Pinto', 'Gabriel Freitas', 'Sofia Martins'],
    turismo: ['Helena Prado', 'Otávio Lins', 'Marina Lopes', 'Caio Ribeiro', 'Débora Farias', 'Igor Sales', 'Natália Cunha', 'Vitor Azevedo'],
  };
  const demoStages = ['novo', 'novo', 'em_atendimento', 'qualificado', 'proposta_enviada', 'em_negociacao', 'venda_realizada', 'perdido', 'em_atendimento'];

  // 1) Horizonte Imóveis — Demo (dados exatos do WorkHub do Muse, empresa id 3:
  // 9 leads, valores por lead, equipa Mariana Costa / Rafael Almeida,
  // 7 follow-ups, campanha "Captação de Leads — Residencial Aurora").
  if (await db.findOne('companies', { email: 'demo@worklab.com.br' })) { existing.push('Horizonte Imóveis — Demo'); } else {
  const imoveis = await makeCompany('Horizonte Imóveis — Demo', 'Cliente Demo', 'demo@worklab.com.br', 'demo1234');
  // created_at fixo em dez/2026 para as datas do Muse (09/12, 08/12, ...).
  const imoveisLeads = [
    { name: 'Ana Beatriz Santos', value_cents: 42000000, stage: 'novo', source: 'meta_ads', assigned_to: 'Mariana Costa', created_at: '2026-12-09T08:15:00.000Z' },
    { name: 'Carlos Eduardo Lima', value_cents: 38500000, stage: 'novo', source: 'meta_ads', assigned_to: 'Rafael Almeida', created_at: '2026-12-08T09:20:00.000Z' },
    { name: 'Fernanda Oliveira', value_cents: 42000000, stage: 'em_atendimento', source: 'meta_ads', assigned_to: 'Mariana Costa', created_at: '2026-12-07T09:10:00.000Z' },
    { name: 'Juliana Castro', value_cents: 51200000, stage: 'proposta_enviada', source: 'meta_ads', assigned_to: 'Mariana Costa', created_at: '2026-12-05T09:09:00.000Z' },
    { name: 'Marcos Vinícius Rocha', value_cents: 42000000, stage: 'em_negociacao', source: 'meta_ads', assigned_to: 'Rafael Almeida', created_at: '2026-12-04T09:05:00.000Z' },
    { name: 'Roberto Almeida', value_cents: 38500000, stage: 'venda_realizada', source: 'meta_ads', assigned_to: 'Mariana Costa', created_at: '2026-12-01T09:09:00.000Z' },
    { name: 'Camila Duarte', value_cents: 35000000, stage: 'perdido', source: 'meta_ads', assigned_to: 'Rafael Almeida', created_at: '2026-11-30T09:09:00.000Z' },
    { name: 'Patrícia Mendes', value_cents: 46800000, stage: 'qualificado', source: 'indicacao', assigned_to: 'Mariana Costa', created_at: '2026-12-06T10:30:00.000Z' },
    { name: 'Bruno Ferreira', value_cents: 0, stage: 'em_atendimento', source: 'whatsapp', assigned_to: 'Rafael Almeida', created_at: '2026-12-08T11:00:00.000Z' },
  ];
  const imoveisLeadRows = [];
  for (let i = 0; i < imoveisLeads.length; i++) {
    const d = imoveisLeads[i];
    imoveisLeadRows.push(await makeLead(imoveis.id, {
      name: d.name, phone: `1198000000${i}`, email: `lead${i + 1}@exemplo.com`,
      stage: d.stage, source: d.source, value_cents: d.value_cents,
      assigned_to: d.assigned_to, created_at: d.created_at,
      campaign: d.source === 'meta_ads' ? 'Captação de Leads — Residencial Aurora' : null, notes: 'Lead de demonstração.',
    }));
  }
  const leadByName = (n) => imoveisLeadRows.find((l) => l.name === n);
  await db.insert('meta_configs', { company_id: imoveis.id, ad_account_id: null, page_name: 'Horizonte Imóveis', page_id: null, form_name: 'Residencial Aurora — Quero saber mais', form_id: null, field_mapping: {}, status: 'pronta', last_sync_at: null }).catch(() => null);
  await db.insert('meta_campaigns', { company_id: imoveis.id, name: 'Captação de Leads — Residencial Aurora', spend: 845.5, impressions: 48230, clicks: 1936, leads_count: 7, start_date: '2026-11-10', end_date: '2026-12-10' });
  // Follow-ups do Muse: 5 pendentes (3 em atraso + 2 para hoje, relativos à
  // data da criação) e 2 concluídos. O título de teste "envvvvv" do Muse foi
  // corrigido para um título real de acompanhamento.
  const at = (daysOffset, hh, mm) => { const d = new Date(); d.setDate(d.getDate() + daysOffset); d.setHours(hh, mm, 0, 0); return d.toISOString(); };
  const imoveisFollowups = [
    { title: 'Ligar para confirmar o interesse e agendar a visita', lead: 'Fernanda Oliveira', due_at: at(-2, 10, 0), done: false },
    { title: 'Enviar mensagem de boas-vindas e apresentar o empreendimento', lead: 'Ana Beatriz Santos', due_at: at(-1, 14, 9), done: false },
    { title: 'Enviar a proposta com as condições de pagamento', lead: 'Marcos Vinícius Rocha', due_at: at(-1, 16, 9), done: false },
    { title: 'Enviar mensagem de acompanhamento no WhatsApp', lead: 'Bruno Ferreira', due_at: at(0, 12, 0), done: false },
    { title: 'Visita ao apartamento decorado', lead: 'Juliana Castro', due_at: at(0, 13, 9), done: false },
    { title: 'Primeiro contacto com o lead', lead: 'Carlos Eduardo Lima', due_at: at(-3, 10, 0), done: true },
    { title: 'Enviar catálogo de imóveis', lead: 'Patrícia Mendes', due_at: at(-2, 15, 0), done: true },
  ];
  for (const f of imoveisFollowups) {
    const l = leadByName(f.lead);
    await db.insert('followups', { company_id: imoveis.id, lead_id: l ? l.id : null, title: f.title, due_at: f.due_at, done: f.done });
  }
  await db.insert('team_members', { company_id: imoveis.id, name: 'Mariana Costa', role: 'Corretora', email: 'mariana@exemplo.com' });
  await db.insert('team_members', { company_id: imoveis.id, name: 'Rafael Almeida', role: 'Corretor', email: 'rafael@exemplo.com' });
  const conv = await db.insert('whatsapp_conversations', { company_id: imoveis.id, contact_name: imoveisLeads[0].name, phone: '11980000000' });
  await db.insert('whatsapp_messages', { conversation_id: conv.id, direction: 'in', body: 'Olá! Vi o anúncio e quero saber mais sobre os imóveis. (mensagem de demonstração)' });
  await db.insert('whatsapp_messages', { conversation_id: conv.id, direction: 'out', body: 'Olá! Claro, vou te enviar as opções disponíveis. (resposta de demonstração)' });
  created.push('Horizonte Imóveis — Demo');
  }

  // 2) Patas & Pelos Pet Shop — Demo
  if (await db.findOne('companies', { email: 'petshop@demo.worklab.com.br' })) { existing.push('Patas & Pelos Pet Shop — Demo'); } else {
  const pet = await makeCompany('Patas & Pelos Pet Shop — Demo', 'Demo Pet Shop', 'petshop@demo.worklab.com.br', 'petshop1234');
  const petFields = [
    ['pet_name', 'Nome do pet', 'text'], ['pet_species', 'Espécie', 'text'],
    ['pet_breed', 'Raça', 'text'], ['pet_age', 'Idade do pet', 'text'], ['pet_service', 'Serviço', 'text'],
  ];
  for (const [key, label, type] of petFields) await db.insert('custom_fields', { company_id: pet.id, key, label, type });
  const petNames = ['Thor', 'Mel', 'Bob', 'Luna', 'Max', 'Nina', 'Rex', 'Bella', 'Simba'];
  for (let i = 0; i < 9; i++) {
    await makeLead(pet.id, {
      name: demoNames.petshop[i], phone: `1198100000${i}`, email: `pet${i + 1}@exemplo.com`,
      stage: demoStages[i], source: 'manual',
      custom_fields: { pet_name: petNames[i], pet_species: i % 2 ? 'Gato' : 'Cão', pet_breed: 'SRD', pet_age: `${1 + (i % 8)} anos`, pet_service: i % 2 ? 'Banho e tosa' : 'Consulta' },
    });
  }
  const petLeads = await db.list('leads', { company_id: pet.id });
  for (let i = 0; i < 3; i++) {
    await db.insert('followups', { company_id: pet.id, lead_id: petLeads[i].id, title: `Retornar contato — ${demoNames.petshop[i]}`, due_at: new Date(Date.now() + (i + 1) * 86400000).toISOString(), done: false });
  }
  await db.insert('team_members', { company_id: pet.id, name: 'Carla Pet (demo)', role: 'Atendimento', email: 'carla@exemplo.com' });
  const petConv = await db.insert('whatsapp_conversations', { company_id: pet.id, contact_name: demoNames.petshop[0], phone: '11981000000' });
  await db.insert('whatsapp_messages', { conversation_id: petConv.id, direction: 'in', body: 'Olá! Quero agendar banho e tosa para o Thor. (mensagem de demonstração)' });
  await db.insert('whatsapp_messages', { conversation_id: petConv.id, direction: 'out', body: 'Olá! Claro, temos horário amanhã de manhã. (resposta de demonstração)' });
  created.push('Patas & Pelos Pet Shop — Demo');
  }

  // 3) Rota Livre Viagens — Demo
  if (await db.findOne('companies', { email: 'turismo@demo.worklab.com.br' })) { existing.push('Rota Livre Viagens — Demo'); } else {
  const tur = await makeCompany('Rota Livre Viagens — Demo', 'Demo Viagens', 'turismo@demo.worklab.com.br', 'turismo1234');
  const turFields = [
    ['destination', 'Destino', 'text'], ['travel_date', 'Data da viagem', 'date'], ['travelers', 'Número de viajantes', 'number'],
  ];
  for (const [key, label, type] of turFields) await db.insert('custom_fields', { company_id: tur.id, key, label, type });
  const destinations = ['Porto Seguro', 'Gramado', 'Natal', 'Florianópolis', 'Rio de Janeiro', 'Salvador', 'Fortaleza', 'Foz do Iguaçu'];
  for (let i = 0; i < 8; i++) {
    await makeLead(tur.id, {
      name: demoNames.turismo[i], phone: `1198200000${i}`, email: `viagem${i + 1}@exemplo.com`,
      stage: demoStages[i], source: i < 4 ? 'meta_ads' : 'manual',
      custom_fields: { destination: destinations[i], travel_date: `2027-0${1 + (i % 6)}-15`, travelers: String(2 + (i % 3)) },
    });
  }
  const turLeads = await db.list('leads', { company_id: tur.id });
  for (let i = 0; i < 3; i++) {
    await db.insert('followups', { company_id: tur.id, lead_id: turLeads[i].id, title: `Retornar contato — ${demoNames.turismo[i]}`, due_at: new Date(Date.now() + (i + 1) * 86400000).toISOString(), done: false });
  }
  await db.insert('team_members', { company_id: tur.id, name: 'Rafa Viagens (demo)', role: 'Consultor', email: 'rafa@exemplo.com' });
  const turConv = await db.insert('whatsapp_conversations', { company_id: tur.id, contact_name: demoNames.turismo[0], phone: '11982000000' });
  await db.insert('whatsapp_messages', { conversation_id: turConv.id, direction: 'in', body: 'Olá! Quero um pacote para Porto Seguro. (mensagem de demonstração)' });
  await db.insert('whatsapp_messages', { conversation_id: turConv.id, direction: 'out', body: 'Olá! Vou te enviar as opções de pacote. (resposta de demonstração)' });
  created.push('Rota Livre Viagens — Demo');
  }
  console.log('[seed] Empresas demo criadas: ' + (created.join(', ') || 'nenhuma') + ' | já existiam: ' + (existing.join(', ') || 'nenhuma'));
  await db.audit('owner', 'criar_empresas_demo', null, { created, existing });
  return { created, existing };
}

// ---------------------------------------------------------------------------
// Roteamento da API
// ---------------------------------------------------------------------------
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function serveStatic(req, res, pathname) {
  let decoded; try { decoded = decodeURIComponent(pathname); } catch { return sendError(res, 400, 'Pedido inválido.'); }
  let filePath = path.join(PUBLIC_DIR, decoded);
  if (filePath !== PUBLIC_DIR && !filePath.startsWith(PUBLIC_DIR + path.sep)) return sendError(res, 403, 'Acesso negado.');
  if (pathname === '/' || pathname === '') filePath = path.join(PUBLIC_DIR, 'index.html');
  fs.readFile(filePath, (err, data) => {
    if (err) {
      if (pathname.startsWith('/api/') || pathname.startsWith('/webhook/')) return sendError(res, 404, 'Rota não encontrada.');
      return sendError(res, 404, 'Arquivo não encontrado.');
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Content-Length': data.length, ...(res._secHeaders || {}) });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}

async function handleRequest(req, res) {
  res._secHeaders = securityHeaders(req);
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;
  const method = req.method;
  const parts = pathname.split('/').filter(Boolean); // ex.: ['api','crm','leads','123']

  if (method === 'OPTIONS') {
    res.writeHead(204, { ...(res._secHeaders || {}) });
    return res.end();
  }

  // --- Saúde (pública) -----------------------------------------------------
  if (method === 'GET' && pathname === '/health') return sendJson(res, 200, { ok: true });

  // --- Webhook de leads do Meta (público, protegido por segredo) ------------
  if (method === 'POST' && pathname === '/webhook/lead') {
    const secret = process.env.WEBHOOK_SECRET;
    if (!secret) return sendError(res, 503, 'Webhook indisponível: WEBHOOK_SECRET não configurado no servidor.');
    const provided = req.headers['x-webhook-secret'] || url.searchParams.get('secret');
    if (provided !== secret) return sendError(res, 401, 'Segredo do webhook inválido.');
    let body;
    try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); }
    const companyId = body.company_id;
    if (!companyId) return sendError(res, 400, 'company_id é obrigatório.');
    const company = await db.get('companies', companyId);
    if (!company) return sendError(res, 404, 'Empresa não encontrada.');
    if (company.status === 'suspended' || company.status === 'closed') {
      return sendError(res, 403, 'Empresa suspensa ou encerrada: leads não são aceites.');
    }
    const fields = body.fields || {};
    const leadData = {
      name: fields.full_name || fields.name || '',
      phone: fields.phone_number || fields.phone || '',
      email: fields.email || '',
      company_name: fields.company_name || fields.company || '',
      meta_lead_id: body.meta_lead_id || null,
      campaign: body.campaign || null, adset: body.adset || null, ad: body.ad || null,
      lead_date: body.lead_date || null,
      meta_campaign_id: body.campaign_id || null,
      meta_campaign_name: body.campaign_name || null,
      source: 'meta_ads',
      value_cents: leadValueCents(body),
      assigned_to: body.assigned_to || null,
      custom_fields: Object.fromEntries(Object.entries(fields).filter(([k]) => !['full_name', 'name', 'phone_number', 'phone', 'email', 'company_name', 'company'].includes(k))),
    };
    if (!leadData.name && !leadData.phone && !leadData.email) {
      await db.insert('meta_sync_log', { company_id: companyId, kind: 'webhook', received: 1, imported: 0, duplicates: 0, invalid: 1 });
      return sendError(res, 400, 'Lead inválido: sem nome, telefone ou email.');
    }
    const result = await insertLeadDeduped(companyId, leadData);
    await db.insert('meta_sync_log', { company_id: companyId, kind: 'webhook', received: 1, imported: result.duplicate ? 0 : 1, duplicates: result.duplicate ? 1 : 0, invalid: 0 });
    if (result.duplicate) return sendJson(res, 201, { ok: true, duplicado: true, imported: false });
    return sendJson(res, 201, { ok: true, imported: true, lead_id: result.lead.id });
  }

  // --- Callback OAuth do Facebook (público; a segurança é o `state`) --------
  // O Facebook redireciona para aqui depois do login/aprovações. Troca o
  // `code` por token, guarda-o encriptado e volta para a aba Meta Ads.
  if (method === 'GET' && pathname === '/api/crm/meta/oauth/callback') {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const errParam = url.searchParams.get('error');
    const redirectBase = (process.env.BASE_URL || '').replace(/\/$/, '');
    const appUrl = redirectBase || '';
    const back = (q) => {
      res.writeHead(302, { Location: appUrl + '/#/crm/meta' + q });
      return res.end();
    };
    if (errParam) { console.error('[meta] OAuth negado:', errParam, url.searchParams.get('error_description') || ''); return back('?meta=denied'); }
    const st = state ? oauthStates.get(state) : null;
    if (!st || !code || (st.kind && st.kind !== 'meta')) return back('?meta=error');
    oauthStates.delete(state);
    if (Date.now() - st.createdAt > META_OAUTH_STATE_TTL_MS) return back('?meta=expired');
    if (!metaAppConfigured()) return back('?meta=not_configured');
    try {
      const redirectUri = metaRedirectUri();
      const qs = new URLSearchParams({
        client_id: process.env.META_APP_ID, redirect_uri: redirectUri,
        client_secret: process.env.META_APP_SECRET, code,
      });
      let resTok = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + '/oauth/access_token?' + qs.toString());
      let tokData = await resTok.json().catch(() => ({}));
      if (!resTok.ok || !tokData.access_token) throw new Error((tokData.error && tokData.error.message) || 'Troca do código falhou.');
      // Token de longa duração (~60 dias).
      const qs2 = new URLSearchParams({
        grant_type: 'fb_exchange_token', client_id: process.env.META_APP_ID,
        client_secret: process.env.META_APP_SECRET, fb_exchange_token: tokData.access_token,
      });
      const resLong = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + '/oauth/access_token?' + qs2.toString());
      const longData = await resLong.json().catch(() => ({}));
      const accessToken = (resLong.ok && longData.access_token) ? longData.access_token : tokData.access_token;
      const expiresIn = (resLong.ok && longData.expires_in) ? longData.expires_in : tokData.expires_in;
      const me = await graphGet('/me', accessToken, { fields: 'id,name' });
      await storeMetaToken(st.companyId, accessToken, expiresIn, me);
      // Guarda os tokens das Páginas (para o webhook leadgen e ler leads).
      try {
        const pages = await graphGet('/me/accounts', accessToken, { fields: 'id,name,category,access_token', limit: 50 });
        for (const p of (pages.data || [])) {
          if (!p.access_token) continue;
          const existing = (await db.list('meta_page_tokens', { company_id: st.companyId })).find((t) => t.page_id === p.id);
          if (existing) await db.update('meta_page_tokens', existing.id, { access_token_encrypted: encryptMetaToken(p.access_token), page_name: p.name });
          else await db.insert('meta_page_tokens', { company_id: st.companyId, page_id: p.id, page_name: p.name, access_token_encrypted: encryptMetaToken(p.access_token) });
        }
      } catch (e) { console.error('[meta] listar Páginas falhou:', e.message); }
      await db.upsert('meta_configs', 'company_id', {
        company_id: st.companyId, status: 'connected',
        facebook_user_id: me.id || null, facebook_user_name: me.name || null,
        connected_at: new Date().toISOString(), oauth_status: 'connected',
      });
      await db.audit('client:' + st.companyId, 'ligar_meta_oauth', st.companyId, { facebook_user: me.name || me.id });
      return back('?meta=connected');
    } catch (e) {
      console.error('[meta] callback OAuth falhou:', e.message);
      return back('?meta=error');
    }
  }

  // --- Callback OAuth do WhatsApp (público; a segurança é o `state`) -------
  // O Facebook redireciona para aqui depois do login/aprovações. Troca o
  // `code` por token (de longa duração, ~60 dias), guarda-o encriptado e
  // volta para a aba WhatsApp — onde o cliente escolhe a conta (WABA) e o
  // número e pede o código de verificação no WhatsApp.
  if (method === 'GET' && pathname === '/api/crm/whatsapp/oauth/callback') {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const errParam = url.searchParams.get('error');
    const redirectBase = (process.env.BASE_URL || '').replace(/\/$/, '');
    const appUrl = redirectBase || '';
    const back = (q) => {
      res.writeHead(302, { Location: appUrl + '/#/crm/whatsapp' + q });
      return res.end();
    };
    if (errParam) { console.error('[whatsapp] OAuth negado:', errParam, url.searchParams.get('error_description') || ''); return back('?wa=denied'); }
    const st = state ? oauthStates.get(state) : null;
    if (!st || !code || st.kind !== 'whatsapp') return back('?wa=error');
    oauthStates.delete(state);
    if (Date.now() - st.createdAt > META_OAUTH_STATE_TTL_MS) return back('?wa=expired');
    if (!metaAppConfigured()) return back('?wa=not_configured');
    try {
      const redirectUri = whatsappRedirectUri();
      const qs = new URLSearchParams({
        client_id: process.env.META_APP_ID, redirect_uri: redirectUri,
        client_secret: process.env.META_APP_SECRET, code,
      });
      const resTok = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + '/oauth/access_token?' + qs.toString());
      const tokData = await resTok.json().catch(() => ({}));
      if (!resTok.ok || !tokData.access_token) throw new Error((tokData.error && tokData.error.message) || 'Troca do código falhou.');
      // Token de longa duração (~60 dias).
      const qs2 = new URLSearchParams({
        grant_type: 'fb_exchange_token', client_id: process.env.META_APP_ID,
        client_secret: process.env.META_APP_SECRET, fb_exchange_token: tokData.access_token,
      });
      const resLong = await fetch('https://graph.facebook.com/' + META_GRAPH_VERSION + '/oauth/access_token?' + qs2.toString());
      const longData = await resLong.json().catch(() => ({}));
      const accessToken = (resLong.ok && longData.access_token) ? longData.access_token : tokData.access_token;
      await db.upsert('whatsapp_settings', 'company_id', {
        company_id: st.companyId,
        system_user_token_encrypted: encryptMetaToken(accessToken),
        status: 'token_saved',
      });
      await db.audit('client:' + st.companyId, 'ligar_whatsapp_oauth', st.companyId, {});
      return back('?wa=connected');
    } catch (e) {
      console.error('[whatsapp] callback OAuth falhou:', e.message);
      return back('?wa=error');
    }
  }

  // --- Webhook do Meta (leadgen) — leads em tempo real ----------------------
  // Verificação: GET com hub.mode=subscribe + hub.verify_token.
  // Eventos: POST com entry[].changes[] (field=leadgen, value.leadgen_id).
  // O webhook só traz IDs: o lead é lido com o token da Página e importado.
  if (pathname === '/webhooks/meta') {
    if (method === 'GET') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token');
      const challenge = url.searchParams.get('hub.challenge');
      const verifyToken = process.env.META_WEBHOOK_VERIFY_TOKEN;
      if (!verifyToken) { res.writeHead(403, { 'Content-Type': 'text/plain' }); return res.end('META_WEBHOOK_VERIFY_TOKEN não configurado.'); }
      if (mode === 'subscribe' && token === verifyToken && challenge) {
        res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end(challenge);
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' }); return res.end('Verificação falhou.');
    }
    if (method === 'POST') {
      let body;
      try { body = await readBody(req); } catch { body = {}; }
      // Responde 200 rápido (o Meta volta a tentar até 36 h se falhar).
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ ok: true }));
      try {
        for (const entry of (body.entry || [])) {
          for (const change of (entry.changes || [])) {
            if (change.field !== 'leadgen' || !change.value || !change.value.leadgen_id) continue;
            const pageId = change.value.page_id || entry.id;
            const pageTokens = await db.list('meta_page_tokens');
            const pt = pageTokens.find((t) => String(t.page_id) === String(pageId));
            if (!pt) { console.error('[meta] webhook: sem token da Página', pageId); continue; }
            let pageToken;
            try { pageToken = decryptMetaToken(pt.access_token_encrypted); } catch {
              await db.insert('meta_sync_log', { company_id: pt.company_id, kind: 'webhook', received: 1, imported: 0, duplicates: 0, invalid: 1, note: 'Não foi possível desencriptar o token da Página. Desliga e volta a ligar o Facebook.' }).catch(() => {});
              continue;
            }
            let lead;
            try {
              lead = await graphGet('/' + change.value.leadgen_id, pageToken, { fields: 'created_time,field_data,ad_id,adset_id,campaign_id' });
            } catch (e) {
              // Leads de teste da ferramenta do Meta nem sempre são legíveis
              // pela API — e um token sem leads_retrieval também falha aqui.
              // Antes isto caía no catch geral sem deixar rasto; agora fica
              // no Registo de sincronizações, com a causa.
              console.error('[meta] webhook: ler lead falhou:', e.message);
              await db.insert('meta_sync_log', { company_id: pt.company_id, kind: 'webhook', received: 1, imported: 0, duplicates: 0, invalid: 1, note: 'O Meta avisou de um lead novo, mas não foi possível lê-lo: ' + metaErrorText(e, 'Erro do Meta') + ' (Os leads de teste da ferramenta do Meta nem sempre são legíveis pela API — testa com um lead real de anúncio.)' }).catch(() => {});
              continue;
            }
            const cfg = await db.findOne('meta_configs', { company_id: pt.company_id }).catch(() => null);
            // Com campanha escolhida, ignora leads de outras campanhas
            // que usam o mesmo formulário.
            const leadCampaignId = lead.campaign_id || change.value.campaign_id || null;
            if (cfg && cfg.campaign_id && leadCampaignId && String(leadCampaignId) !== String(cfg.campaign_id)) {
              await db.insert('meta_sync_log', { company_id: pt.company_id, kind: 'webhook', received: 1, imported: 0, duplicates: 0, invalid: 0, note: 'Lead ignorado: é de outra campanha (' + leadCampaignId + '), não da campanha escolhida (' + cfg.campaign_id + ').' }).catch(() => {});
              continue;
            }
            const mapped = mapMetaLeadFields(lead.field_data, {
              meta_lead_id: lead.id || change.value.leadgen_id,
              meta_campaign_id: leadCampaignId,
              meta_campaign_name: cfg ? (cfg.campaign_name || cfg.form_name || null) : null,
              campaign: cfg ? (cfg.campaign_name || null) : null,
              adset: lead.adset_id || change.value.adset_id || null,
              ad: lead.ad_id || change.value.ad_id || null,
              lead_date: lead.created_time || null, source: 'meta_ads',
            });
            if (!mapped.name && !mapped.phone && !mapped.email) {
              await db.insert('meta_sync_log', { company_id: pt.company_id, kind: 'webhook', received: 1, imported: 0, duplicates: 0, invalid: 1, note: 'Lead recebido do Meta sem nome, telefone ou email reconhecíveis. Campos recebidos: ' + JSON.stringify(lead.field_data || []).slice(0, 300) }).catch(() => {});
              continue;
            }
            const result = await insertLeadDeduped(pt.company_id, mapped);
            await db.insert('meta_sync_log', { company_id: pt.company_id, kind: 'webhook', received: 1, imported: result.duplicate ? 0 : 1, duplicates: result.duplicate ? 1 : 0, invalid: 0, note: null });
          }
        }
      } catch (e) { console.error('[meta] webhook leadgen falhou:', e.message); }
      return;
    }
    return sendError(res, 404, 'Rota não encontrada.');
  }

  // --- Webhook do WhatsApp (Cloud API) — mensagens em tempo real -----------
  // Verificação: GET com hub.mode=subscribe + hub.verify_token (o mesmo
  // token que está no Railway: WHATSAPP_WEBHOOK_VERIFY_TOKEN, ou o
  // META_WEBHOOK_VERIFY_TOKEN se aquele não existir).
  // No painel do Meta (Webhooks > Whatsapp Business Account): URL de
  // callback https://<base>/webhooks/whatsapp e subscrever "messages".
  // Eventos: POST com entry[].changes[] (field=messages):
  //   value.messages[] — mensagem nova do cliente. Só chegam as mensagens
  //   novas, depois da ligação; as conversas antigas NÃO vêm.
  //   value.statuses[] — entregue/lida das mensagens enviadas pelo CRM.
  if (pathname === '/webhooks/whatsapp') {
    if (method === 'GET') {
      const mode = url.searchParams.get('hub.mode');
      const token = url.searchParams.get('hub.verify_token');
      const challenge = url.searchParams.get('hub.challenge');
      const verifyToken = whatsappVerifyToken();
      if (!verifyToken) { res.writeHead(403, { 'Content-Type': 'text/plain' }); return res.end('WHATSAPP_WEBHOOK_VERIFY_TOKEN não configurado.'); }
      if (mode === 'subscribe' && token === verifyToken && challenge) {
        res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end(challenge);
      }
      res.writeHead(403, { 'Content-Type': 'text/plain' }); return res.end('Verificação falhou.');
    }
    if (method === 'POST') {
      let body;
      try { body = await readBody(req); } catch { body = {}; }
      // Responde 200 rápido (o Meta volta a tentar se falhar).
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ ok: true }));
      try {
        if (body.object && body.object !== 'whatsapp_business_account') return;
        for (const entry of (body.entry || [])) {
          for (const change of (entry.changes || [])) {
            if (change.field !== 'messages' || !change.value) continue;
            const value = change.value;
            if (value.messaging_product && value.messaging_product !== 'whatsapp') continue;
            const phoneNumberId = (value.metadata && value.metadata.phone_number_id) || null;
            // A empresa é a dona deste número de telefone.
            let companyId = null;
            if (phoneNumberId) {
              const allSettings = await db.list('whatsapp_settings').catch(() => []);
              const found = allSettings.find((s) => String(s.phone_number_id) === String(phoneNumberId));
              if (found) companyId = found.company_id;
            }
            if (!companyId) { console.error('[whatsapp] webhook: número sem empresa ligada', phoneNumberId); continue; }
            const company = await db.get('companies', companyId).catch(() => null);
            if (!company || company.status === 'suspended' || company.status === 'closed') continue;
            const contacts = {};
            for (const c of (value.contacts || [])) contacts[c.wa_id] = (c.profile && c.profile.name) || '';
            // Estados das mensagens enviadas pelo CRM (entregue/lida).
            for (const st of (value.statuses || [])) {
              if (!st.id) continue;
              const msgs = await db.list('whatsapp_messages', { wa_message_id: st.id }).catch(() => []);
              for (const m of msgs) await db.update('whatsapp_messages', m.id, { status: st.status || m.status }).catch(() => {});
            }
            // Mensagens novas do cliente.
            for (const msg of (value.messages || [])) {
              if (!msg.from || msg.from === 'status') continue;
              const text = waInboundText(msg);
              if (!text) continue;
              const conv = await findOrCreateWaConversation(companyId, msg.from, contacts[msg.from] || '');
              const at = msg.timestamp ? new Date(Number(msg.timestamp) * 1000).toISOString() : new Date().toISOString();
              await db.insert('whatsapp_messages', {
                conversation_id: conv.id, direction: 'in', body: text,
                wa_message_id: msg.id || null, status: 'received', kind: msg.type || 'text',
                template_name: null, created_at: at,
              });
              await db.update('whatsapp_conversations', conv.id, {
                last_customer_message_at: at,
                unread_count: Number(conv.unread_count || 0) + 1,
                updated_at: new Date().toISOString(),
              }).catch(() => {});
            }
          }
        }
      } catch (e) { console.error('[whatsapp] webhook falhou:', e.message); }
      return;
    }
    return sendError(res, 404, 'Rota não encontrada.');
  }

  // --- Auth -----------------------------------------------------------------
  if (pathname.startsWith('/api/auth/')) {
    if (method === 'POST' && pathname === '/api/auth/client') {
      let body; try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); }
      const email = String(body.email || '').trim().toLowerCase();
      const code = String(body.code || '');
      if (!email || !code) return sendError(res, 400, 'Email e código são obrigatórios.');
      const ip = clientIp(req);
      const blockedFor = loginBlocked(ip, 'client:' + email);
      if (blockedFor > 0) { await db.audit('client:' + email, 'login_bloqueado', null, { reason: 'rate_limit' }).catch(() => {}); return sendRateLimited(res, blockedFor); }
      const fail = async () => { loginRecordFailure(ip, 'client:' + email); return sendError(res, 401, 'Email ou código inválidos.'); };
      const companies = await db.list('companies');
      const company = companies.find((c) => String(c.email || '').trim().toLowerCase() === email);
      if (!company) return fail();
      if (company.status === 'suspended' || company.status === 'closed') return sendError(res, 403, 'Empresa suspensa ou encerrada.');
      const access = await db.getCompanyAccess(company.id);
      if (!access || !access.active || String(access.email || '').trim().toLowerCase() !== email) return fail();
      if (!verifySecret(code, access.code_hash)) return fail();
      loginClearFailures(ip, 'client:' + email);
      const { token, expiresAt } = await createSession('client', company.id);
      await db.audit('client:' + company.id, 'login_cliente', company.id, {});
      return sendJson(res, 200, { ok: true, token, expires_at: expiresAt, scope: 'client', company: publicCompany(company) });
    }
    if (method === 'POST' && pathname === '/api/auth/owner') {
      let body; try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); }
      const pin = String(body.pin || '');
      const ip = clientIp(req);
      const blockedFor = loginBlocked(ip, 'owner');
      if (blockedFor > 0) { await db.audit('owner', 'login_bloqueado', null, { reason: 'rate_limit' }).catch(() => {}); return sendRateLimited(res, blockedFor); }
      const pinHash = await db.getOwnerPinHash();
      if (!pinHash) return sendError(res, 503, 'PIN do dono ainda não configurado no servidor.');
      if (!verifySecret(pin, pinHash)) { loginRecordFailure(ip, 'owner'); return sendError(res, 401, 'PIN inválido.'); }
      loginClearFailures(ip, 'owner');
      const { token, expiresAt } = await createSession('owner', null);
      await db.audit('owner', 'login_dono', null, {});
      return sendJson(res, 200, { ok: true, token, expires_at: expiresAt, scope: 'owner' });
    }
    if (method === 'POST' && pathname === '/api/auth/internal') {
      let body; try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); }
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !password) return sendError(res, 400, 'Email e senha são obrigatórios.');
      const ip = clientIp(req);
      const blockedFor = loginBlocked(ip, 'internal:' + email);
      if (blockedFor > 0) { await db.audit('internal:' + email, 'login_bloqueado', null, { reason: 'rate_limit' }).catch(() => {}); return sendRateLimited(res, blockedFor); }
      const fail = async () => { loginRecordFailure(ip, 'internal:' + email); await db.audit('internal:' + email, 'login_interno_falhado', null, { email }); return sendError(res, 401, 'Email ou senha inválidos.'); };
      const users = await db.list('internal_users').catch(() => []);
      const user = users.find((u) => String(u.email || '').toLowerCase() === email);
      if (!user) return fail();
      if (user.active === false) { await db.audit('internal:' + user.id, 'login_interno_desativado', null, { email, user_id: user.id }); return sendError(res, 403, 'Acesso desativado pelo proprietário.'); }
      if (!verifySecret(password, user.password_hash)) return fail();
      loginClearFailures(ip, 'internal:' + email);
      const { token, expiresAt } = await createSession('internal', null, user.id);
      await db.update('internal_users', user.id, { last_login_at: new Date().toISOString() }).catch(() => {});
      await db.audit('internal:' + user.id, 'login_interno', null, { email, user_id: user.id });
      const fresh = await db.get('internal_users', user.id);
      fresh.effective_permissions = await resolvePermissions(fresh);
      return sendJson(res, 200, { ok: true, token, expires_at: expiresAt, scope: 'internal', user: publicInternalUser(fresh) });
    }
    if (method === 'GET' && pathname === '/api/auth/me') {
      const session = await getSession(req);
      if (!session) return sendError(res, 401, 'Não autenticado.');
      if (session.scope === 'owner') return sendJson(res, 200, { ok: true, scope: 'owner' });
      if (session.scope === 'internal') {
        const user = await getActiveInternalUser(session);
        if (!user) return sendError(res, 403, 'Colaborador desativado ou inexistente.');
        return sendJson(res, 200, { ok: true, scope: 'internal', user: publicInternalUser(user) });
      }
      const company = await getActiveCompany(session);
      if (!company) return sendError(res, 403, 'Empresa suspensa, encerrada ou inexistente.');
      return sendJson(res, 200, { ok: true, scope: 'client', company: publicCompany(company) });
    }
    if (method === 'POST' && pathname === '/api/auth/logout') {
      const session = await getSession(req);
      if (session) await db.deleteSession(session.token_hash);
      return sendJson(res, 200, { ok: true });
    }
    return sendError(res, 404, 'Rota de autenticação não encontrada.');
  }

  // --- Dono (/api/owner/*) ---------------------------------------------------
  if (pathname.startsWith('/api/owner/')) {
    const session = await requireAuth(req, res, 'owner');
    if (!session) return;
    let body = {};
    if (['POST', 'PUT', 'DELETE'].includes(method)) { try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); } }

    // GET /api/owner/overview
    if (method === 'GET' && pathname === '/api/owner/overview') {
      const companies = await db.list('companies');
      const leads = await db.list('leads');
      const contracts = await db.list('contracts');
      const finance = await db.list('finance_entries');
      const activeContracts = contracts.filter((c) => c.status === 'active');
      const recurringRevenueCents = activeContracts.reduce((s, c) => s + (Number(c.value_cents) || 0), 0);
      const openReceivables = finance.filter((f) => f.kind === 'receivable' && !f.paid);
      const receivablesOpenCents = openReceivables.reduce((s, f) => s + (Number(f.amount_cents) || 0), 0);
      const today = new Date().toISOString().slice(0, 10);
      const overdueReceivables = openReceivables.filter((f) => f.due_date && f.due_date < today);
      const overdueReceivablesCents = overdueReceivables.reduce((s, f) => s + (Number(f.amount_cents) || 0), 0);
      const won = leads.filter((l) => l.stage === 'venda_realizada').length;
      const wonValueCents = leads.filter((l) => l.stage === 'venda_realizada').reduce((t, l) => t + (Number(l.value_cents) || 0), 0);
      const openValueCents = leads.filter((l) => !['venda_realizada', 'perdido'].includes(l.stage || 'novo')).reduce((t, l) => t + (Number(l.value_cents) || 0), 0);
      const summaries = await ownerCompanySummaries(companies, leads);
      const auditRows = await db.list('audit_log');
      return sendJson(res, 200, {
        ok: true,
        // Campos antigos (compatibilidade).
        companies: companies.length,
        companies_by_status: COMPANY_STATUSES.reduce((o, s) => ({ ...o, [s]: companies.filter((c) => c.status === s).length }), {}),
        leads: leads.length,
        recurring_revenue_cents: recurringRevenueCents,
        receivables_open_cents: receivablesOpenCents,
        won_sales: won,
        // Campos do Painel da Worklab (como no WorkHub do Muse).
        total_companies: companies.length,
        active_companies: companies.filter((c) => c.status === 'active').length,
        total_leads: leads.length,
        active_contracts: activeContracts.length,
        open_receivables_count: openReceivables.length,
        overdue_receivables_count: overdueReceivables.length,
        overdue_receivables_cents: overdueReceivablesCents,
        won_sales_value_cents: wonValueCents,
        open_value_cents: openValueCents,
        leads_by_company: summaries.map((c) => ({ name: c.name, count: c.leads_count })),
        recent_activity: auditRows.slice(0, 8).map((a) => ({
          created_at: a.created_at, action: a.action, actor: a.actor || 'sistema',
          detail: auditDetail(a),
        })),
        company_list: summaries,
      });
    }
    // POST /api/owner/seed-demo — só o dono: cria as 3 empresas demo a pedido,
    // sem apagar nada e sem duplicar as que já existem (pelo e-mail).
    if (method === 'POST' && pathname === '/api/owner/seed-demo') {
      const result = await seedDemoCompanies();
      return sendJson(res, 200, { ok: true, created: result.created, existing: result.existing });
    }
    // GET/POST /api/owner/finance — contrato do Muse: amount (R$), type
    // receita/despesa, date (vencimento), company, contract_id.
    if (pathname === '/api/owner/finance') {
      if (method === 'GET') {
        const [entries, companies, contracts] = await Promise.all([db.list('finance_entries'), db.list('companies'), db.list('contracts')]);
        const companiesById = Object.fromEntries(companies.map((c) => [c.id, c]));
        const contractsById = Object.fromEntries(contracts.map((c) => [c.id, c]));
        return sendJson(res, 200, { ok: true, finance: entries.map((e) => enrichFinanceEntry(e, companiesById, contractsById)) });
      }
      if (method === 'POST') {
        const amountCents = body.amount_cents !== undefined ? Number(body.amount_cents) : toCents(body.amount);
        if (!body.description || !Number.isFinite(amountCents)) return sendError(res, 400, 'description e amount são obrigatórios.');
        const kind = body.kind === 'payable' || body.type === 'despesa' ? 'payable'
          : body.kind === 'receivable' || body.type === 'receita' ? 'receivable'
          : body.kind && ['receivable', 'payable'].includes(body.kind) ? body.kind : 'receivable';
        let contractId = body.contract_id || null;
        let companyId = body.company_id || null;
        if (!companyId && body.company) companyId = await resolveCompanyId(body.company);
        if (contractId) {
          const contract = await db.get('contracts', contractId).catch(() => null);
          if (!contract) return sendError(res, 400, 'Contrato não encontrado.');
          if (!companyId && contract.company_id) companyId = contract.company_id;
        }
        const entry = await db.insert('finance_entries', { company_id: companyId, contract_id: contractId, kind, description: body.description, amount_cents: amountCents, due_date: body.due_date || body.date || null, paid: Boolean(body.paid) });
        await db.audit('owner', 'criar_financeiro', companyId, { id: entry.id });
        const [companies, contracts] = await Promise.all([db.list('companies'), db.list('contracts')]);
        return sendJson(res, 201, { ok: true, finance: enrichFinanceEntry(entry, Object.fromEntries(companies.map((c) => [c.id, c])), Object.fromEntries(contracts.map((c) => [c.id, c]))) });
      }
    }
    // PUT/DELETE /api/owner/finance/:id — marcar pago/pendente e apagar.
    if (parts.length === 4 && parts[2] === 'finance' && parts[3]) {
      const entry = await db.get('finance_entries', parts[3]);
      if (!entry) return sendError(res, 404, 'Lançamento não encontrado.');
      if (method === 'PUT') {
        const patch = {};
        if (body.paid !== undefined) patch.paid = Boolean(body.paid);
        if (body.description !== undefined) patch.description = body.description;
        if (body.amount !== undefined || body.amount_cents !== undefined) {
          const cents = body.amount_cents !== undefined ? Number(body.amount_cents) : toCents(body.amount);
          if (!Number.isFinite(cents)) return sendError(res, 400, 'amount inválido.');
          patch.amount_cents = cents;
        }
        if (body.date !== undefined || body.due_date !== undefined) patch.due_date = body.due_date || body.date || null;
        const updated = await db.update('finance_entries', parts[3], patch);
        await db.audit('owner', 'atualizar_financeiro', updated.company_id || null, { id: updated.id });
        return sendJson(res, 200, { ok: true, finance: updated });
      }
      if (method === 'DELETE') {
        await db.remove('finance_entries', parts[3]);
        await db.audit('owner', 'remover_financeiro', entry.company_id || null, { id: entry.id });
        return sendJson(res, 200, { ok: true });
      }
    }
    // GET/POST /api/owner/contracts — contrato do Muse: company (empresa),
    // service, amount (valor mensal em R$), start_date, months, notes, status.
    if (pathname === '/api/owner/contracts') {
      if (method === 'GET') {
        const [contracts, companies] = await Promise.all([db.list('contracts'), db.list('companies')]);
        const companiesById = Object.fromEntries(companies.map((c) => [c.id, c]));
        return sendJson(res, 200, { ok: true, contracts: contracts.map((c) => enrichContract(c, companiesById)) });
      }
      if (method === 'POST') {
        const companyId = body.company_id ? await resolveCompanyId(body.company_id) : (body.company ? await resolveCompanyId(body.company) : null);
        if (!companyId) return sendError(res, 400, 'company (empresa) é obrigatória.');
        const amountCents = body.value_cents !== undefined ? Number(body.value_cents) : toCents(body.amount);
        if (!Number.isFinite(amountCents)) return sendError(res, 400, 'amount inválido.');
        const status = mapContractStatus(body.status) || 'active';
        const contract = await db.insert('contracts', {
          company_id: companyId,
          title: body.service || body.title || '',
          value_cents: amountCents,
          months: body.months !== undefined && body.months !== '' && body.months !== null ? Number(body.months) : null,
          status,
          start_date: body.start_date || null,
          notes: body.notes || null,
        });
        await db.audit('owner', 'criar_contrato', companyId, { id: contract.id });
        const companies = await db.list('companies');
        return sendJson(res, 201, { ok: true, contract: enrichContract(contract, Object.fromEntries(companies.map((c) => [c.id, c]))) });
      }
    }
    // PUT/DELETE /api/owner/contracts/:id
    if (parts.length === 4 && parts[2] === 'contracts' && parts[3]) {
      const contract = await db.get('contracts', parts[3]);
      if (!contract) return sendError(res, 404, 'Contrato não encontrado.');
      if (method === 'PUT') {
        const patch = {};
        if (body.company || body.company_id) {
          const cid = await resolveCompanyId(body.company_id || body.company);
          if (!cid) return sendError(res, 400, 'company (empresa) não encontrada.');
          patch.company_id = cid;
        }
        if (body.service !== undefined || body.title !== undefined) patch.title = body.service || body.title || '';
        if (body.amount !== undefined || body.value_cents !== undefined) {
          const cents = body.value_cents !== undefined ? Number(body.value_cents) : toCents(body.amount);
          if (!Number.isFinite(cents)) return sendError(res, 400, 'amount inválido.');
          patch.value_cents = cents;
        }
        if (body.months !== undefined) patch.months = (body.months === '' || body.months === null) ? null : Number(body.months);
        if (body.start_date !== undefined) patch.start_date = body.start_date || null;
        if (body.notes !== undefined) patch.notes = body.notes || null;
        if (body.status !== undefined) {
          const st = mapContractStatus(body.status);
          if (!st) return sendError(res, 400, 'status inválido.');
          patch.status = st;
        }
        const updated = await db.update('contracts', parts[3], patch);
        await db.audit('owner', 'atualizar_contrato', updated.company_id || null, { id: updated.id });
        const companies = await db.list('companies');
        return sendJson(res, 200, { ok: true, contract: enrichContract(updated, Object.fromEntries(companies.map((c) => [c.id, c]))) });
      }
      if (method === 'DELETE') {
        await db.remove('contracts', parts[3]);
        await db.audit('owner', 'remover_contrato', contract.company_id || null, { id: contract.id });
        return sendJson(res, 200, { ok: true });
      }
    }
    // GET /api/owner/audit
    if (method === 'GET' && pathname === '/api/owner/audit') {
      const rows = await db.list('audit_log');
      return sendJson(res, 200, {
        ok: true,
        audit: rows.slice(0, 200).map((a) => ({
          created_at: a.created_at, action: a.action, actor: a.actor || 'sistema',
          detail: auditDetail(a), company_id: a.company_id || null,
        })),
      });
    }
    // GET/POST /api/owner/companies/:id/access
    if (parts.length === 5 && parts[2] === 'companies' && parts[4] === 'access') {
      const companyId = parts[3];
      const company = await db.get('companies', companyId);
      if (!company) return sendError(res, 404, 'Empresa não encontrada.');
      if (method === 'GET') {
        const access = await db.getCompanyAccess(companyId);
        return sendJson(res, 200, { ok: true, access: access ? { email: access.email || company.email || '', active: Boolean(access.active) } : null });
      }
      if (method === 'POST') {
        const existing = await db.getCompanyAccess(companyId);
        // Sem código: só atualiza e-mail/estado do acesso que já existe
        // (ativar/desativar sem redefinir o código).
        if (!body.code) {
          if (!existing) return sendError(res, 400, 'email e code são obrigatórios para definir o acesso pela primeira vez.');
          await db.setCompanyAccess(companyId, { email: String(body.email || existing.email).trim().toLowerCase(), code_hash: existing.code_hash, active: body.active !== false });
          await db.audit('owner', body.active === false ? 'desativar_acesso_empresa' : 'reativar_acesso_empresa', companyId, { email: body.email || existing.email });
          return sendJson(res, 200, { ok: true, message: 'Acesso do cliente atualizado.' });
        }
        if (!body.email) return sendError(res, 400, 'email e code são obrigatórios.');
        await db.setCompanyAccess(companyId, { email: String(body.email).trim().toLowerCase(), code_hash: hashSecret(body.code), active: body.active !== false });
        await db.audit('owner', 'definir_acesso_empresa', companyId, { email: body.email });
        return sendJson(res, 200, { ok: true, message: 'Código de acesso definido.' });
      }
    }
    // POST /api/owner/companies/:id/open — o dono abre o CRM da empresa
    // (impersonação): cria uma sessão de cliente para essa empresa.
    if (method === 'POST' && parts.length === 5 && parts[2] === 'companies' && parts[4] === 'open') {
      const companyId = parts[3];
      const company = await db.get('companies', companyId);
      if (!company) return sendError(res, 404, 'Empresa não encontrada.');
      if (company.status === 'suspended' || company.status === 'closed') return sendError(res, 403, 'Empresa suspensa ou encerrada: o CRM não pode ser aberto.');
      const { token, expiresAt } = await createSession('client', companyId);
      await db.audit('owner', 'abrir_crm_empresa', companyId, { name: company.name });
      return sendJson(res, 200, { ok: true, token, expires_at: expiresAt, scope: 'client', company: publicCompany(company) });
    }
    // /api/owner/companies (lista e criação)
    if (pathname === '/api/owner/companies') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, companies: await ownerCompanySummaries(await db.list('companies')) });
      if (method === 'POST') {
        if (!body.name) return sendError(res, 400, 'name é obrigatório.');
        const company = await db.insert('companies', { name: body.name, contact_name: body.contact_name || '', email: body.email || '', status: COMPANY_STATUSES.includes(body.status) ? body.status : 'pending_approval' });
        if (body.email && body.code) await db.setCompanyAccess(company.id, { email: String(body.email).trim().toLowerCase(), code_hash: hashSecret(body.code), active: true });
        await db.audit('owner', 'criar_empresa', company.id, { name: company.name });
        return sendJson(res, 201, { ok: true, company: publicCompany(company) });
      }
    }
    // /api/owner/companies/:id
    if (parts.length === 4 && parts[2] === 'companies') {
      const companyId = parts[3];
      const company = await db.get('companies', companyId);
      if (!company) return sendError(res, 404, 'Empresa não encontrada.');
      if (method === 'GET') return sendJson(res, 200, { ok: true, company: publicCompany(company) });
      if (method === 'PUT') {
        const patch = {};
        if (body.name !== undefined) patch.name = body.name;
        if (body.contact_name !== undefined) patch.contact_name = body.contact_name;
        if (body.email !== undefined) patch.email = body.email;
        if (body.status !== undefined) {
          if (!COMPANY_STATUSES.includes(body.status)) return sendError(res, 400, 'status inválido.');
          patch.status = body.status;
        }
        if (body.status_reason !== undefined) patch.status_reason = body.status_reason || null;
        if (body.status_reason_at !== undefined) patch.status_reason_at = body.status_reason_at || null;
        if (patch.status_reason && !patch.status_reason_at) patch.status_reason_at = new Date().toISOString();
        const updated = await db.update('companies', companyId, patch);
        await db.audit('owner', 'atualizar_empresa', companyId, patch);
        return sendJson(res, 200, { ok: true, company: publicCompany(updated) });
      }
      if (method === 'DELETE') {
        // Remover a empresa e o CRM dela: apaga os dados da empresa em
        // todas as tabelas (leads, follow-ups, equipa, Meta, WhatsApp,
        // contratos, financeiro, projetos e acesso do cliente).
        const related = ['leads', 'followups', 'team_members', 'meta_campaigns', 'meta_sync_log', 'custom_fields', 'whatsapp_quick_replies', 'projects'];
        const projectIds = new Set((await db.list('projects', { company_id: companyId }).catch(() => [])).map((p) => p.id));
        for (const table of related) {
          const rows = await db.list(table, { company_id: companyId }).catch(() => []);
          for (const row of rows) await db.remove(table, row.id);
        }
        const convs = await db.list('whatsapp_conversations', { company_id: companyId }).catch(() => []);
        for (const conv of convs) {
          const msgs = await db.list('whatsapp_messages', { conversation_id: conv.id }).catch(() => []);
          for (const m of msgs) await db.remove('whatsapp_messages', m.id);
          await db.remove('whatsapp_conversations', conv.id);
        }
        const tasks = await db.list('tasks').catch(() => []);
        for (const t of tasks) if (projectIds.has(t.project_id)) await db.remove('tasks', t.id);
        await db.remove('meta_configs', companyId).catch(() => {});
        await db.remove('whatsapp_settings', companyId).catch(() => {});
        await db.remove('company_access', companyId).catch(() => {});
        const contracts = await db.list('contracts', { company_id: companyId }).catch(() => []);
        for (const ct of contracts) await db.remove('contracts', ct.id);
        const finance = await db.list('finance_entries', { company_id: companyId }).catch(() => []);
        for (const f of finance) await db.remove('finance_entries', f.id);
        await db.remove('companies', companyId);
        await db.audit('owner', 'remover_empresa', companyId, {});
        return sendJson(res, 200, { ok: true });
      }
    }
    // --- Colaboradores internos (Etapa 01.2) — só o dono gere -------------
    if (method === 'GET' && pathname === '/api/owner/departments') {
      return sendJson(res, 200, { ok: true, departments: DEPARTMENTS, modules: PERMISSION_MODULES.map(([key, label]) => ({ key, label })), operations: PERMISSION_OPERATIONS, role_presets: ROLE_PRESETS });
    }
    if (pathname === '/api/owner/roles') {
      if (method === 'GET') {
        const roles = await db.list('roles').catch(() => []);
        return sendJson(res, 200, { ok: true, roles, presets: ROLE_PRESETS });
      }
      if (method === 'POST') {
        const name = String(body.name || '').trim().toLowerCase();
        if (!name) return sendError(res, 400, 'name é obrigatório.');
        const perms = normalizePermissions(body.permissions || []);
        if (!perms) return sendError(res, 400, 'permissions inválidas.');
        const existing = await db.findOne('roles', { name }).catch(() => null);
        const role = existing
          ? await db.update('roles', existing.id, { permissions: perms, updated_at: new Date().toISOString() })
          : await db.insert('roles', { name, permissions: perms });
        await db.audit('owner', 'guardar_papel_interno', null, { name, permissions: perms });
        return sendJson(res, existing ? 200 : 201, { ok: true, role });
      }
    }
    if (pathname === '/api/owner/internal-users') {
      if (method === 'GET') {
        const users = await db.list('internal_users').catch(() => []);
        const out = [];
        for (const u of users) { u.effective_permissions = await resolvePermissions(u); out.push(publicInternalUser(u)); }
        return sendJson(res, 200, { ok: true, users: out, departments: DEPARTMENTS, modules: PERMISSION_MODULES.map(([key, label]) => ({ key, label })) });
      }
      if (method === 'POST') {
        if (!body.name || !body.email || !body.password) return sendError(res, 400, 'name, email e password são obrigatórios.');
        if (String(body.password).length < 8) return sendError(res, 400, 'A senha tem de ter pelo menos 8 caracteres.');
        const v = await validateInternalUserInput(body, null);
        if (v.error) return sendError(res, 400, v.error);
        const user = await db.insert('internal_users', {
          name: v.patch.name, email: v.patch.email, password_hash: hashSecret(body.password),
          role: v.patch.role || 'colaborador', department: v.patch.department || null,
          permissions: v.patch.permissions || [], company_ids: v.patch.company_ids || [],
          active: v.patch.active !== false, last_login_at: null,
        });
        await db.audit('owner', 'criar_colaborador', null, { user_id: user.id, email: user.email, department: user.department, role: user.role, permissions: user.permissions, company_ids: user.company_ids });
        user.effective_permissions = await resolvePermissions(user);
        return sendJson(res, 201, { ok: true, user: publicInternalUser(user) });
      }
    }
    if (parts.length >= 4 && parts[2] === 'internal-users' && parts[3]) {
      const userId = parts[3];
      const existing = await db.get('internal_users', userId).catch(() => null);
      if (!existing) return sendError(res, 404, 'Colaborador não encontrado.');
      if (method === 'GET' && parts.length === 4) {
        existing.effective_permissions = await resolvePermissions(existing);
        return sendJson(res, 200, { ok: true, user: publicInternalUser(existing) });
      }
      if (method === 'GET' && parts.length === 5 && parts[4] === 'history') {
        const rows = await db.list('audit_log');
        const history = rows.filter((a) => {
          const d = a.details || {};
          return d.user_id === userId || a.actor === 'internal:' + userId || (d.email && String(d.email).toLowerCase() === String(existing.email).toLowerCase());
        }).slice(0, 200).map((a) => ({ created_at: a.created_at, action: a.action, actor: a.actor, detail: auditDetail(a) }));
        return sendJson(res, 200, { ok: true, history });
      }
      if (method === 'PUT' && parts.length === 4) {
        // Um colaborador nunca se edita a si próprio por aqui: esta rota é
        // /api/owner/* e já exigiu âmbito owner acima (elevação bloqueada).
        const v = await validateInternalUserInput(body, userId);
        if (v.error) return sendError(res, 400, v.error);
        const patch = { ...v.patch, updated_at: new Date().toISOString() };
        if (body.password) {
          if (String(body.password).length < 8) return sendError(res, 400, 'A senha tem de ter pelo menos 8 caracteres.');
          patch.password_hash = hashSecret(body.password);
        }
        const updated = await db.update('internal_users', userId, patch);
        let revoked = 0;
        if (patch.active === false || patch.password_hash) revoked = await revokeInternalSessions(userId);
        await db.audit('owner', patch.active === false ? 'desativar_colaborador' : 'atualizar_colaborador', null,
          { user_id: userId, email: updated.email, changed: Object.keys(patch).filter((k) => k !== 'password_hash'), sessions_revoked: revoked });
        updated.effective_permissions = await resolvePermissions(updated);
        return sendJson(res, 200, { ok: true, user: publicInternalUser(updated), sessions_revoked: revoked });
      }
      if (method === 'POST' && parts.length === 5 && (parts[4] === 'deactivate' || parts[4] === 'activate')) {
        const active = parts[4] === 'activate';
        const updated = await db.update('internal_users', userId, { active, updated_at: new Date().toISOString() });
        const revoked = active ? 0 : await revokeInternalSessions(userId);
        await db.audit('owner', active ? 'ativar_colaborador' : 'desativar_colaborador', null, { user_id: userId, email: updated.email, sessions_revoked: revoked });
        updated.effective_permissions = await resolvePermissions(updated);
        return sendJson(res, 200, { ok: true, user: publicInternalUser(updated), sessions_revoked: revoked });
      }
      if (method === 'DELETE' && parts.length === 4) {
        // Sem apagamento destrutivo: desativar + revogar sessões.
        const updated = await db.update('internal_users', userId, { active: false, updated_at: new Date().toISOString() });
        const revoked = await revokeInternalSessions(userId);
        await db.audit('owner', 'desativar_colaborador', null, { user_id: userId, email: updated.email, sessions_revoked: revoked, via: 'delete' });
        return sendJson(res, 200, { ok: true, deactivated: true, sessions_revoked: revoked });
      }
    }
    return sendError(res, 404, 'Rota do dono não encontrada.');
  }

  // --- Equipa interna (/api/internal/*) — Etapa 01.2 ------------------------
  // Dono passa sempre; colaborador precisa da permissão do módulo/operação;
  // cliente recebe 403 em tudo. Dados de clientes só dos vinculados.
  if (pathname.startsWith('/api/internal/')) {
    let body = {};
    if (['POST', 'PUT', 'DELETE'].includes(method)) { try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); } }

    if (method === 'GET' && pathname === '/api/internal/me') {
      const session = await requireInternal(req, res, null);
      if (!session) return;
      if (session.isOwner) return sendJson(res, 200, { ok: true, scope: 'owner', permissions: ALL_PERMISSIONS, departments: DEPARTMENTS });
      return sendJson(res, 200, { ok: true, scope: 'internal', user: publicInternalUser(session.user), departments: DEPARTMENTS });
    }
    if (method === 'GET' && pathname === '/api/internal/overview') {
      const session = await requireInternal(req, res, 'crm:read');
      if (!session) return;
      const companies = (await db.list('companies')).filter((c) => session.isOwner || internalCanSeeCompany(session, c.id));
      const ids = new Set(companies.map((c) => c.id));
      const leads = (await db.list('leads')).filter((l) => ids.has(l.company_id));
      const projects = (await db.list('projects')).filter((pr) => !pr.company_id || ids.has(pr.company_id));
      return sendJson(res, 200, { ok: true, companies: companies.length, leads: leads.length, projects: projects.length,
        company_list: await ownerCompanySummaries(companies, leads) });
    }
    if (method === 'GET' && pathname === '/api/internal/companies') {
      const session = await requireInternal(req, res, 'clientes:read');
      if (!session) return;
      const companies = (await db.list('companies')).filter((c) => session.isOwner || internalCanSeeCompany(session, c.id));
      return sendJson(res, 200, { ok: true, companies: await ownerCompanySummaries(companies) });
    }
    if (method === 'GET' && pathname === '/api/internal/team') {
      const session = await requireInternal(req, res, 'configuracoes:read');
      if (!session) return;
      const users = await db.list('internal_users').catch(() => []);
      return sendJson(res, 200, { ok: true, users: users.map((u) => ({ id: u.id, name: u.name, email: u.email, department: u.department, role: u.role, active: u.active !== false })) });
    }
    if (await handleOpsRoutes(req, res, method, pathname, parts, url, body)) return;
    // Módulos sensíveis: sem permissão explícita, 403 (financeiro/contratos
    // nunca vêm por padrão). Com permissão, só dados de clientes vinculados.
    if (method === 'GET' && (pathname === '/api/internal/finance' || pathname === '/api/internal/contracts')) {
      const mod = pathname.endsWith('finance') ? 'financeiro' : 'contratos';
      const session = await requireInternal(req, res, `${mod}:read`);
      if (!session) return;
      const table = mod === 'financeiro' ? 'finance_entries' : 'contracts';
      const rows = (await db.list(table)).filter((r) => session.isOwner || (r.company_id && internalCanSeeCompany(session, r.company_id)));
      return sendJson(res, 200, { ok: true, [table]: rows });
    }
    if (method === 'GET' && pathname === '/api/internal/reports') {
      const session = await requireInternal(req, res, 'relatorios:read');
      if (!session) return;
      const companies = (await db.list('companies')).filter((c) => session.isOwner || internalCanSeeCompany(session, c.id));
      const ids = new Set(companies.map((c) => c.id));
      const leads = (await db.list('leads')).filter((l) => ids.has(l.company_id));
      return sendJson(res, 200, { ok: true, companies: companies.length, leads: leads.length,
        leads_by_stage: STAGES.reduce((o, s) => ({ ...o, [s]: leads.filter((l) => (l.stage || 'novo') === s).length }), {}) });
    }
    // --- WorkLab AI Studio (Etapa 01.5, fundação) -------------------------
    // Dono administra; colaborador só com ai_studio:read; cliente 403.
    // Leitura da estrutura apenas: qualquer escrita (ativar agente, executar,
    // reunir, automatizar) é rejeitada — isso é a Etapa 02, com aprovação.
    if (pathname === '/api/internal/ai-studio' || pathname.startsWith('/api/internal/ai-studio/')) {
      const session = await requireInternal(req, res, 'ai_studio:read');
      if (!session) return;
      if (method !== 'GET') {
        return sendError(res, 409, 'WorkLab AI Studio ainda não está configurado (Etapa 01.5). Ativação e execuções só na Etapa 02, com aprovação do proprietário.');
      }
      await ensureAiStudioSeed();
      const sub = pathname.slice('/api/internal/ai-studio'.length).replace(/^\//, '');
      const seg = sub ? sub.split('/').map(decodeURIComponent) : [];
      if (!seg.length) return sendJson(res, 200, { ok: true, ...aiStudioOverview() });
      if (seg[0] === 'agents' && seg.length === 1) {
        let agents = (await db.list('ai_agents')).map(publicAiAgent)
          .sort((a, b) => (a.sort_order || 0) - (b.sort_order || 0));
        const q = url.searchParams;
        if (q.get('department')) agents = agents.filter((a) => a.department === q.get('department'));
        if (q.get('q')) { const t = q.get('q').toLowerCase(); agents = agents.filter((a) => (a.name + ' ' + a.specialty + ' ' + a.department).toLowerCase().includes(t)); }
        if (q.get('first_team') === 'true') agents = agents.filter((a) => a.first_team);
        const pg = paginate(agents, q);
        return sendJson(res, 200, { ok: true, agents: pg.items, pagination: pg, agents_active: 0 });
      }
      if (seg[0] === 'agents' && seg.length === 2) {
        const row = (await db.list('ai_agents')).find((a) => a.slug === seg[1] || a.id === seg[1]);
        if (!row) return sendError(res, 404, 'Agente não encontrado.');
        return sendJson(res, 200, { ok: true, agent: { ...publicAiAgent(row),
          profile: { instructions: null, professional_personality: null, objectives: publicAiAgent(row).responsibilities,
            authorized_tools: [], knowledge_sources: [], assigned_tasks: [], execution_history: [],
            recommendations: [], approval_requests: [], tokens_used: 0, cost_cents: 0,
            note: 'Estrutura de apresentação apenas. Configuração operacional na Etapa 02.' } } });
      }
      if (seg[0] === 'sections' && seg.length === 2) {
        const sec = aiStudioOverview().sections.find((x) => x.key === seg[1]);
        if (!sec) return sendError(res, 404, 'Secção do AI Studio não encontrada.');
        return sendJson(res, 200, { ok: true, section: sec, items: [],
          note: sec.status === 'fundacao' ? 'Fundação navegável nesta etapa.' : 'Sem registos: funcionalidade depende da Etapa 02. Nada é simulado.' });
      }
      return sendError(res, 404, 'Rota do AI Studio não encontrada.');
    }
    return sendError(res, 404, 'Rota interna não encontrada.');
  }

  // --- Cliente (/api/crm/*) ---------------------------------------------------
  if (pathname.startsWith('/api/crm/')) {
    const session = await requireAuth(req, res, 'client');
    if (!session) return;
    const companyId = session.company_id;
    let body = {};
    if (['POST', 'PUT', 'DELETE'].includes(method)) { try { body = await readBody(req); } catch (e) { return sendError(res, 400, e.message); } }
    // Se o cliente tentar indicar outra empresa, bloqueia.
    if (body.company_id && !checkCompanyScope(session, body.company_id)) return sendError(res, 403, 'Não pode aceder a dados de outra empresa.');
    const q = url.searchParams;

    // GET /api/crm/dashboard — como no WorkHub do Muse (Dashboard.tsx):
    // 4 KPIs, leads do Meta, follow-ups, equipa, financeiro de vendas,
    // funil por etapa, precisa de atenção e leads por origem.
    if (method === 'GET' && pathname === '/api/crm/dashboard') {
      const leads = await db.list('leads', { company_id: companyId });
      const followups = await db.list('followups', { company_id: companyId });
      const team = await db.list('team_members', { company_id: companyId });
      const countsByStage = STAGES.reduce((o, st) => ({ ...o, [st]: leads.filter((l) => l.stage === st).length }), {});
      const val = (l) => Number(l.value_cents) || 0;
      const isOpen = (l) => !['venda_realizada', 'perdido'].includes(l.stage || 'novo');
      const openLeads = leads.filter(isOpen);
      const wonLeads = leads.filter((l) => l.stage === 'venda_realizada');
      const lostLeads = leads.filter((l) => l.stage === 'perdido');
      const openValueCents = openLeads.reduce((t, l) => t + val(l), 0);
      const wonValueCents = wonLeads.reduce((t, l) => t + val(l), 0);
      const lostValueCents = lostLeads.reduce((t, l) => t + val(l), 0);
      const closed = wonLeads.length + lostLeads.length;
      const conversion = closed ? Math.round((wonLeads.length / closed) * 100) : null;
      const now = new Date();
      const todayStr = now.toISOString().slice(0, 10);
      const isOverdue = (f) => !f.done && f.due_at && new Date(f.due_at) < now;
      const isToday = (f) => !f.done && f.due_at && String(f.due_at).slice(0, 10) === todayStr;
      const overdue = followups.filter(isOverdue);
      const dueToday = followups.filter(isToday);
      const leadById = Object.fromEntries(leads.map((l) => [l.id, l]));
      const withLead = (f) => ({ ...f, lead_name: (leadById[f.lead_id] && leadById[f.lead_id].name) || f.lead_name || '', lead_stage: (leadById[f.lead_id] && leadById[f.lead_id].stage) || null });
      const pendingFu = followups.filter((f) => !f.done).sort((a, b) => String(a.due_at || '').localeCompare(String(b.due_at || '')));
      const metaLeads = leads.filter((l) => l.source === 'meta_ads').sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
      const teamStats = team.map((m) => {
        const mine = leads.filter((l) => l.assigned_to === m.name);
        return { ...m, leads_count: mine.length, open_count: mine.filter(isOpen).length, won_count: mine.filter((l) => l.stage === 'venda_realizada').length };
      });
      // Vendas ganhas por mês (últimos 6 meses) — mês da venda = created_at do lead ganho.
      const months = [];
      for (let i = 5; i >= 0; i--) { const d = new Date(now.getFullYear(), now.getMonth() - i, 1); months.push({ key: d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'), label: d.toLocaleDateString('pt-BR', { month: 'short' }).replace('.', ''), value_cents: 0 }); }
      for (const l of wonLeads) { const k = String(l.created_at || '').slice(0, 7); const m = months.find((x) => x.key === k); if (m) m.value_cents += val(l); }
      const funnelByStage = STAGES.map((st) => {
        const rows = leads.filter((l) => l.stage === st);
        return { stage: st, count: rows.length, pct: leads.length ? Math.round((rows.length / leads.length) * 100) : 0, value_cents: rows.reduce((t, l) => t + val(l), 0) };
      });
      const bySource = {};
      for (const l of leads) bySource[l.source || 'manual'] = (bySource[l.source || 'manual'] || 0) + 1;
      return sendJson(res, 200, {
        ok: true, company: publicCompany(session.company),
        counts_by_stage: countsByStage, total_leads: leads.length,
        open_leads: openLeads.length, open_value_cents: openValueCents,
        won_leads: wonLeads.length, won_value_cents: wonValueCents,
        lost_leads: lostLeads.length, lost_value_cents: lostValueCents,
        conversion_pct: conversion,
        followups_overdue: overdue.length, followups_today: dueToday.length,
        followups_open: followups.filter((f) => !f.done).length,
        recent_leads: leads.slice(0, 10).map(publicLead),
        meta_leads: metaLeads.slice(0, 7).map(publicLead),
        meta_new_count: metaLeads.filter((l) => l.stage === 'novo').length,
        followups_due: pendingFu.slice(0, 7).map(withLead),
        followups_attention: [...overdue.map(withLead), ...dueToday.filter((f) => !overdue.includes(f)).map(withLead)].sort((a, b) => String(a.due_at || '').localeCompare(String(b.due_at || ''))).slice(0, 5),
        team: teamStats,
        finance_months: months,
        funnel_by_stage: funnelByStage,
        leads_by_source: Object.entries(bySource).map(([source, count]) => ({ source, count })),
      });
    }

    // GET /api/crm/company (próprios dados) / PUT
    if (pathname === '/api/crm/company') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, company: publicCompany(session.company) });
      if (method === 'PUT') {
        const patch = {};
        if (body.name !== undefined) patch.name = body.name;
        if (body.contact_name !== undefined) patch.contact_name = body.contact_name;
        // O cliente não muda o próprio email de acesso nem o status aqui.
        const updated = await db.update('companies', companyId, patch);
        return sendJson(res, 200, { ok: true, company: publicCompany(updated) });
      }
    }

    // Leads: GET/POST /api/crm/leads ; GET/PUT/DELETE /api/crm/leads/:id ; POST stage
    if (pathname === '/api/crm/leads') {
      if (method === 'GET') {
        let leads = await db.list('leads', { company_id: companyId });
        if (q.get('stage')) leads = leads.filter((l) => l.stage === q.get('stage'));
        if (q.get('source')) leads = leads.filter((l) => l.source === q.get('source'));
        return sendJson(res, 200, { ok: true, leads: leads.map(publicLead) });
      }
      if (method === 'POST') {
        if (!body.name && !body.phone && !body.email) return sendError(res, 400, 'Informe ao menos nome, telefone ou email.');
        if (body.stage && !STAGES.includes(body.stage)) return sendError(res, 400, 'stage inválido.');
        const lead = await db.insert('leads', {
          company_id: companyId, name: body.name || '', phone: cleanPhone(body.phone) || body.phone || '',
          email: String(body.email || '').trim().toLowerCase(), company_name: body.company_name || body.company || '',
          stage: body.stage || 'novo', source: body.source || 'manual',
          value_cents: leadValueCents(body), assigned_to: body.assigned_to || null,
          meta_lead_id: body.meta_lead_id || null, meta_campaign_id: body.meta_campaign_id || null,
          meta_campaign_name: body.meta_campaign_name || null, campaign: body.campaign || null,
          adset: body.adset || null, ad: body.ad || null, lead_date: body.lead_date || null,
          notes: body.notes || '', custom_fields: body.custom_fields || {},
        });
        return sendJson(res, 201, { ok: true, lead: publicLead(lead) });
      }
    }
    if (parts.length >= 4 && parts[2] === 'leads' && parts[3]) {
      const leadId = parts[3];
      const lead = await db.get('leads', leadId);
      if (!lead || lead.company_id !== companyId) return sendError(res, 404, 'Lead não encontrado.');
      if (method === 'POST' && parts[4] === 'stage') {
        if (!STAGES.includes(body.stage)) return sendError(res, 400, 'stage inválido.');
        const updated = await db.update('leads', leadId, { stage: body.stage });
        return sendJson(res, 200, { ok: true, lead: updated });
      }
      if (method === 'GET' && parts.length === 4) return sendJson(res, 200, { ok: true, lead: publicLead(lead) });
      if (method === 'PUT' && parts.length === 4) {
        const patch = {};
        for (const f of ['name', 'phone', 'email', 'company_name', 'stage', 'source', 'campaign', 'adset', 'ad', 'lead_date', 'notes', 'custom_fields', 'meta_lead_id', 'meta_campaign_id', 'meta_campaign_name', 'assigned_to']) {
          if (body[f] !== undefined) patch[f] = body[f];
        }
        if (body.value !== undefined || body.value_cents !== undefined) patch.value_cents = leadValueCents(body);
        if (patch.stage && !STAGES.includes(patch.stage)) return sendError(res, 400, 'stage inválido.');
        if (patch.phone) patch.phone = cleanPhone(patch.phone);
        const updated = await db.update('leads', leadId, patch);
        return sendJson(res, 200, { ok: true, lead: publicLead(updated) });
      }
      if (method === 'DELETE' && parts.length === 4) {
        await db.remove('leads', leadId);
        return sendJson(res, 200, { ok: true });
      }
    }

    // Follow-ups
    if (pathname === '/api/crm/followups') {
      if (method === 'GET') {
        let rows = await db.list('followups', { company_id: companyId });
        if (q.get('lead_id')) rows = rows.filter((f) => f.lead_id === q.get('lead_id'));
        return sendJson(res, 200, { ok: true, followups: rows });
      }
      if (method === 'POST') {
        if (!body.title) return sendError(res, 400, 'title é obrigatório.');
        if (body.lead_id) {
          const lead = await db.get('leads', body.lead_id);
          if (!lead || lead.company_id !== companyId) return sendError(res, 404, 'Lead não encontrado.');
        }
        const fu = await db.insert('followups', { company_id: companyId, lead_id: body.lead_id || null, title: body.title, due_at: body.due_at || null, done: false });
        return sendJson(res, 201, { ok: true, followup: fu });
      }
    }
    if (method === 'POST' && parts.length === 5 && parts[2] === 'followups' && parts[4] === 'done') {
      const fu = await db.get('followups', parts[3]);
      if (!fu || fu.company_id !== companyId) return sendError(res, 404, 'Follow-up não encontrado.');
      const updated = await db.update('followups', parts[3], { done: true });
      return sendJson(res, 200, { ok: true, followup: updated });
    }

    // Equipa
    if (pathname === '/api/crm/team') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, team: await db.list('team_members', { company_id: companyId }) });
      if (method === 'POST') {
        if (!body.name) return sendError(res, 400, 'name é obrigatório.');
        const member = await db.insert('team_members', { company_id: companyId, name: body.name, role: body.role || '', email: body.email || '' });
        return sendJson(res, 201, { ok: true, member });
      }
    }

    // Campos personalizados
    if (pathname === '/api/crm/custom-fields') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, custom_fields: await db.list('custom_fields', { company_id: companyId }) });
      if (method === 'POST') {
        if (!body.key || !body.label) return sendError(res, 400, 'key e label são obrigatórios.');
        const field = await db.insert('custom_fields', { company_id: companyId, key: body.key, label: body.label, type: body.type || 'text' });
        return sendJson(res, 201, { ok: true, custom_field: field });
      }
    }
    if (method === 'DELETE' && parts.length === 4 && parts[2] === 'custom-fields') {
      const field = await db.get('custom_fields', parts[3]);
      if (!field || field.company_id !== companyId) return sendError(res, 404, 'Campo não encontrado.');
      await db.remove('custom_fields', parts[3]);
      return sendJson(res, 200, { ok: true });
    }

    // Meta: config (só leitura — a ligação é feita pelo Facebook/OAuth.
    // A ligação manual foi removida a pedido do João: só OAuth.)
    if (pathname === '/api/crm/meta') {
      if (method === 'GET') {
        const cfg = await db.findOne('meta_configs', { company_id: companyId });
        const tok = await getMetaToken(companyId);
        return sendJson(res, 200, {
          ok: true,
          meta: cfg || null,
          oauth: {
            configured: metaAppConfigured(),
            connected: Boolean(tok),
            facebook_user_name: tok ? (tok.facebook_user_name || null) : null,
            token_expires_at: tok ? (tok.token_expires_at || null) : null,
          },
        });
      }
    }
    // Meta: campanhas (só leitura — são as campanhas sincronizadas do Meta,
    // usadas no filtro de Relatórios. O registo manual foi removido.)
    if (pathname === '/api/crm/meta/campaigns') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, campaigns: await db.list('meta_campaigns', { company_id: companyId }) });
    }
    // Meta: importação (estilo CSV)
    if (method === 'POST' && pathname === '/api/crm/meta/import') {
      const rows = Array.isArray(body.rows) ? body.rows : [];
      let imported = 0, duplicates = 0, invalid = 0;
      for (const row of rows) {
        const name = row.name || row.full_name || '';
        const phone = row.phone || row.phone_number || '';
        const email = row.email || '';
        if (!name && !phone && !email) { invalid++; continue; }
        const result = await insertLeadDeduped(companyId, {
          name, phone, email, company_name: row.company || row.company_name || '',
          meta_lead_id: row.meta_lead_id || null, campaign: row.campaign || null,
          adset: row.adset || null, ad: row.ad || null, lead_date: row.lead_date || null,
          meta_campaign_id: row.campaign_id || null, meta_campaign_name: row.campaign_name || null,
          source: 'meta_ads', custom_fields: row.custom_fields || {},
        });
        if (result.duplicate) duplicates++; else imported++;
      }
      await db.insert('meta_sync_log', { company_id: companyId, kind: 'import', received: rows.length, imported, duplicates, invalid });
      // Atualiza last_sync_at da config, se existir.
      const cfg = await db.findOne('meta_configs', { company_id: companyId });
      if (cfg) await db.update('meta_configs', companyId, { last_sync_at: new Date().toISOString() });
      return sendJson(res, 200, { ok: true, imported, duplicates, invalid, received: rows.length });
    }
    // Meta: log de sincronização
    if (method === 'GET' && pathname === '/api/crm/meta/sync-log') {
      return sendJson(res, 200, { ok: true, sync_log: await db.list('meta_sync_log', { company_id: companyId }) });
    }

    // --- Meta OAuth (cliente) ------------------------------------------------
    // POST /api/crm/meta/oauth/start — devolve a URL do Facebook (o navegador
    // não consegue enviar o Bearer token num redirecionamento, por isso o
    // frontend recebe a URL e navega para ela; o `state` liga o callback à
    // empresa, expira em 10 min e só pode ser usado uma vez).
    if (method === 'POST' && pathname === '/api/crm/meta/oauth/start') {
      if (!metaAppConfigured()) return sendError(res, 503, 'A app do Meta ainda não está configurada pela Worklab (META_APP_ID / META_APP_SECRET). Fala com a Worklab.');
      const state = crypto.randomBytes(24).toString('hex');
      oauthStates.set(state, { companyId, createdAt: Date.now() });
      const qs = new URLSearchParams({
        client_id: process.env.META_APP_ID,
        redirect_uri: metaRedirectUri(),
        scope: META_SCOPES.join(','),
        response_type: 'code', state,
      });
      return sendJson(res, 200, { ok: true, url: 'https://www.facebook.com/' + META_GRAPH_VERSION + '/dialog/oauth?' + qs.toString() });
    }
    // GET /api/crm/meta/oauth/status
    if (method === 'GET' && pathname === '/api/crm/meta/oauth/status') {
      const tok = await getMetaToken(companyId);
      return sendJson(res, 200, {
        ok: true,
        configured: metaAppConfigured(),
        connected: Boolean(tok),
        facebook_user_name: tok ? (tok.facebook_user_name || null) : null,
        facebook_user_id: tok ? (tok.facebook_user_id || null) : null,
        token_expires_at: tok ? (tok.token_expires_at || null) : null,
        scopes: tok ? (tok.scopes || null) : null,
      });
    }
    // GET /api/crm/meta/oauth/diagnose — "Testar ligação": verifica, passo a
    // passo, token do utilizador, token da Página, subscrição da Página ao
    // webhook (/{page_id}/subscribed_apps) e leitura de leads do formulário
    // (/{form_id}/leads, só 1, para testar a permissão leads_retrieval).
    // Devolve cada passo com ok true/false e a causa, para o utilizador ver
    // onde é que o fluxo parte — em vez de adivinhar com "0 leads".
    if (method === 'GET' && pathname === '/api/crm/meta/oauth/diagnose') {
      const cfg = await db.findOne('meta_configs', { company_id: companyId }).catch(() => null);
      const steps = [];
      const tok = await ensureFreshMetaToken(companyId);
      if (!tok) {
        steps.push({ key: 'token', label: 'Token do Facebook', ok: false, detail: 'Facebook não ligado. Clica em "Conectar com o Facebook".' });
        return sendJson(res, 200, { ok: true, steps, configured: Boolean(cfg), form_leads_count: null });
      }
      steps.push({ key: 'token', label: 'Token do Facebook', ok: true, detail: 'Ligado como ' + (tok.facebook_user_name || tok.facebook_user_id || 'utilizador') + (tok.token_expires_at ? (' (válido até ' + tok.token_expires_at + ')') : '') });
      if (!cfg || !cfg.page_id || !cfg.form_id) {
        steps.push({ key: 'config', label: 'Conta, campanha, Página e formulário', ok: false, detail: 'Falta escolher a conta, a campanha, a Página e o formulário e clicar em "Guardar seleção".' });
        return sendJson(res, 200, { ok: true, steps, configured: Boolean(cfg), form_leads_count: null });
      }
      steps.push({ key: 'config', label: 'Conta, campanha, Página e formulário', ok: true, detail: (cfg.campaign_name || cfg.campaign_id || '—') + ' · ' + (cfg.page_name || cfg.page_id || '—') + ' · ' + (cfg.form_name || cfg.form_id || '—') });
      const pageToken = await getPageToken(companyId, cfg.page_id, tok.access_token);
      if (!pageToken) {
        steps.push({ key: 'page_token', label: 'Token da Página', ok: false, detail: 'Não há token da Página guardado. Desliga e volta a ligar o Facebook.' });
        return sendJson(res, 200, { ok: true, steps, configured: true, form_leads_count: null });
      }
      steps.push({ key: 'page_token', label: 'Token da Página', ok: true, detail: 'Token da Página disponível para ' + (cfg.page_name || cfg.page_id) + '.' });
      try {
        const subs = await graphGet('/' + cfg.page_id + '/subscribed_apps', pageToken, {});
        const mine = (subs.data || []).find((a) => String(a.id) === String(process.env.META_APP_ID));
        if (mine) {
          steps.push({ key: 'subscribed', label: 'Página subscrita ao webhook', ok: true, detail: 'A Página está subscrita à app WORKHUB (campos: ' + ((mine.subscribed_fields || []).join(', ') || 'leadgen') + ').' });
        } else {
          steps.push({ key: 'subscribed', label: 'Página subscrita ao webhook', ok: false, detail: 'A Página NÃO está subscrita à app WORKHUB. Volta a clicar em "Guardar seleção" — se continuar a falhar, vê a mensagem de erro que aparece agora ao guardar.' });
        }
      } catch (e) {
        steps.push({ key: 'subscribed', label: 'Página subscrita ao webhook', ok: false, detail: 'Não foi possível verificar: ' + metaErrorText(e, 'Erro do Meta') });
      }
      let formLeadsCount = null;
      try {
        const total = await graphGet('/' + cfg.form_id + '/leads', pageToken, { fields: 'id,campaign_id', limit: 100 });
        formLeadsCount = (total.data || []).length;
        const fromCampaign = (total.data || []).filter((r) => !cfg.campaign_id || !r.campaign_id || String(r.campaign_id) === String(cfg.campaign_id)).length;
        steps.push({ key: 'leads_read', label: 'Leitura dos leads do formulário', ok: true, detail: 'O Meta devolveu ' + formLeadsCount + ' lead(s) do formulário (primeiros 100)' + (cfg.campaign_id ? (', ' + fromCampaign + ' da campanha escolhida') : '') + '. Se for 0, o formulário ainda não tem leads — um lead novo de anúncio é o teste definitivo.' });
      } catch (e) {
        steps.push({ key: 'leads_read', label: 'Leitura dos leads do formulário', ok: false, detail: metaErrorText(e, 'Não foi possível ler os leads do formulário') });
      }
      return sendJson(res, 200, { ok: true, steps, configured: true, form_leads_count: formLeadsCount });
    }
    // POST /api/crm/meta/oauth/disconnect — apaga os tokens e desliga.
    if (method === 'POST' && pathname === '/api/crm/meta/oauth/disconnect') {
      await db.remove('meta_oauth_tokens', companyId).catch(() => {});
      const pts = await db.list('meta_page_tokens', { company_id: companyId }).catch(() => []);
      for (const t of pts) await db.remove('meta_page_tokens', t.id).catch(() => {});
      await db.upsert('meta_configs', 'company_id', { company_id: companyId, status: 'por_ligar', oauth_status: 'disconnected' });
      await db.audit('client:' + companyId, 'desligar_meta_oauth', companyId, {});
      return sendJson(res, 200, { ok: true });
    }
    // GET /api/crm/meta/oauth/accounts — contas de anúncios + Páginas do Facebook.
    if (method === 'GET' && pathname === '/api/crm/meta/oauth/accounts') {
      const tok = await ensureFreshMetaToken(companyId);
      if (!tok) return sendError(res, 401, 'Facebook não ligado. Clica em "Conectar com o Facebook".');
      try {
        const [adAccounts, pages] = await Promise.all([
          graphGet('/me/adaccounts', tok.access_token, { fields: 'id,name,account_status,currency', limit: 50 }),
          graphGet('/me/accounts', tok.access_token, { fields: 'id,name,category', limit: 50 }),
        ]);
        return sendJson(res, 200, {
          ok: true,
          ad_accounts: (adAccounts.data || []).map((a) => ({ id: a.id, name: a.name, account_status: a.account_status, currency: a.currency })),
          pages: (pages.data || []).map((p) => ({ id: p.id, name: p.name, category: p.category })),
        });
      } catch (e) {
        return metaErrorResponse(res, e, 'Não foi possível ler as contas do Facebook');
      }
    }
    // GET /api/crm/meta/oauth/campaigns?ad_account_id=... — campanhas da
    // conta de anúncios, com o estado (ativa, pausada, desativada...).
    // O cliente escolhe uma: o relatório e a sincronização passam a mostrar
    // só essa campanha.
    if (method === 'GET' && pathname === '/api/crm/meta/oauth/campaigns') {
      const accountId = normalizeAdAccountId(q.get('ad_account_id'));
      if (!accountId) return sendError(res, 400, 'ad_account_id é obrigatório.');
      const tok = await ensureFreshMetaToken(companyId);
      if (!tok) return sendError(res, 401, 'Facebook não ligado. Clica em "Conectar com o Facebook".');
      try {
        const data = await graphGet('/act_' + accountId + '/campaigns', tok.access_token, { fields: 'id,name,status,effective_status,objective', limit: 100 });
        return sendJson(res, 200, {
          ok: true,
          campaigns: (data.data || []).map((c) => ({
            id: c.id, name: c.name,
            status: c.effective_status || c.status || null,
            objective: c.objective || null,
          })),
        });
      } catch (e) {
        return metaErrorResponse(res, e, 'Não foi possível ler as campanhas do Facebook');
      }
    }
    // GET /api/crm/meta/oauth/forms?page_id=... — formulários de leads da Página.
    // O Meta exige o TOKEN DA PÁGINA para ler leadgen_forms: com o token do
    // utilizador o Meta devolve o erro 190 ("This method must be called with
    // a Page access token"), que antes era mostrado como "ligação expirada".
    if (method === 'GET' && pathname === '/api/crm/meta/oauth/forms') {
      const pageId = q.get('page_id');
      if (!pageId) return sendError(res, 400, 'page_id é obrigatório.');
      const tok = await ensureFreshMetaToken(companyId);
      if (!tok) return sendError(res, 401, 'Facebook não ligado. Clica em "Conectar com o Facebook".');
      const pageToken = await getPageToken(companyId, pageId, tok.access_token);
      if (!pageToken) return sendError(res, 502, 'Não há token da Página guardado para esta Página. Desliga e volta a ligar o Facebook para renovar os tokens da Página.');
      try {
        const data = await graphGet('/' + pageId + '/leadgen_forms', pageToken, { fields: 'id,name,status,leads_count,created_time', limit: 50 });
        return sendJson(res, 200, {
          ok: true,
          forms: (data.data || []).map((f) => ({ id: f.id, name: f.name, status: f.status, leads_count: f.leads_count || 0 })),
        });
      } catch (e) {
        return metaErrorResponse(res, e, 'Não foi possível ler os formulários');
      }
    }
    // POST /api/crm/meta/oauth/select — escolhe conta de anúncios + campanha
    // + Página + formulário, por esta ordem.
    if (method === 'POST' && pathname === '/api/crm/meta/oauth/select') {
      if (!body.ad_account_id || !body.campaign_id || !body.page_id || !body.form_id) return sendError(res, 400, 'Escolhe a conta de anúncios, a campanha, a Página e o formulário.');
      const cfg = await db.upsert('meta_configs', 'company_id', {
        company_id: companyId,
        ad_account_id: String(body.ad_account_id),
        campaign_id: String(body.campaign_id), campaign_name: body.campaign_name || null,
        page_id: String(body.page_id), page_name: body.page_name || null,
        form_id: String(body.form_id), form_name: body.form_name || null,
        status: 'connected', oauth_status: 'connected',
      });
      // Inscreve a Página no webhook leadgen. Sem esta subscrição o Meta
      // NUNCA envia os leads em tempo real, mesmo com o campo leadgen
      // assinado no painel da app. Antes falhava em silêncio ("melhor
      // esforço") e o utilizador só via "(webhook ainda não foi ativado)".
      // Agora o erro real volta na resposta, para o botão "Testar ligação"
      // e a mensagem o mostrarem.
      let webhookSubscribed = false;
      let webhookError = null;
      try {
        const pts = await db.list('meta_page_tokens', { company_id: companyId });
        const pt = pts.find((t) => String(t.page_id) === String(body.page_id));
        if (!pt) {
          webhookError = 'Não há token da Página guardado para esta Página. Desliga e volta a ligar o Facebook.';
        } else {
          const pageToken = decryptMetaToken(pt.access_token_encrypted);
          // O Meta às vezes demora muito a responder aqui; sem limite, o
          // "Guardar seleção" ficava pendurado e o utilizador não sabia se
          // tinha guardado. 15 s chegam — se expirar, a seleção já está
          // guardada e o erro diz para tentar outra vez.
          await withTimeout(
            graphPost('/' + body.page_id + '/subscribed_apps', pageToken, { subscribed_fields: 'leadgen' }),
            15000,
            'O Meta demorou demasiado a responder à subscrição da Página (tempo esgotado).',
          );
          webhookSubscribed = true;
        }
      } catch (e) {
        webhookError = metaErrorText(e, 'Não foi possível subscrever a Página ao webhook');
        console.error('[meta] subscrever Página falhou:', e.message);
      }
      await db.audit('client:' + companyId, 'escolher_meta_oauth', companyId, { ad_account_id: body.ad_account_id, campaign_id: body.campaign_id, page_id: body.page_id, form_id: body.form_id });
      return sendJson(res, 200, { ok: true, meta: cfg, webhook_subscribed: webhookSubscribed, webhook_error: webhookError });
    }
    // GET /api/crm/meta/insights — relatório da campanha (ao vivo quando há
    // token; dados guardados quando não há). Cache de 60 s no servidor.
    if (method === 'GET' && pathname === '/api/crm/meta/insights') {
      const cfg = await db.findOne('meta_configs', { company_id: companyId }).catch(() => null);
      try {
        const data = await fetchMetaInsights(companyId, cfg, { force: q.get('force') === '1' });
        return sendJson(res, 200, { ok: true, ...data });
      } catch (e) {
        return metaErrorResponse(res, e, 'Não foi possível ler os dados do Meta');
      }
    }
    // POST /api/crm/meta/sync — atualiza insights + puxa os leads do formulário.
    if (method === 'POST' && pathname === '/api/crm/meta/sync') {
      const cfg = await db.findOne('meta_configs', { company_id: companyId }).catch(() => null);
      const tok = await ensureFreshMetaToken(companyId);
      let insights = null;
      try { insights = await fetchMetaInsights(companyId, cfg, { force: true }); } catch (e) {
        return metaErrorResponse(res, e, 'Não foi possível ler os dados do Meta');
      }
      let leadSync = { imported: 0, duplicates: 0, invalid: 0, skipped_other_campaign: 0, received: 0, error: null };
      let syncNote = null;
      if (!tok) {
        leadSync.error = 'Facebook não ligado. Clica em "Conectar com o Facebook".';
        syncNote = leadSync.error;
      } else if (!cfg || !cfg.form_id) {
        leadSync.error = 'Escolhe primeiro a conta, a campanha, a Página e o formulário.';
        syncNote = leadSync.error;
      } else {
        try { leadSync = await syncMetaFormLeads(companyId, cfg, tok); } catch (e) {
          // Antes isto era engolido em silêncio e devolvia "0 novos,
          // 0 duplicados" — o que parecia sucesso sem leads. Agora o erro
          // real do Meta fica no registo e na resposta.
          console.error('[meta] sync de leads falhou:', e.message);
          leadSync.error = metaErrorText(e, 'Não foi possível ler os leads do formulário');
          syncNote = leadSync.error;
        }
      }
      await db.insert('meta_sync_log', { company_id: companyId, kind: 'sync', received: leadSync.received, imported: leadSync.imported, duplicates: leadSync.duplicates, invalid: leadSync.invalid, note: syncNote });
      if (cfg) await db.update('meta_configs', companyId, { last_sync_at: new Date().toISOString() });
      return sendJson(res, 200, { ok: true, insights, leads: leadSync, synced_at: new Date().toISOString() });
    }

    // Relatórios — calculados a partir de campanhas + leads. Nunca inventa valores:
    // sem dados, devolve null (o frontend mostra "—").
    if (method === 'GET' && pathname === '/api/crm/reports') {
      const campaignFilter = q.get('campaign') || '';
      const from = q.get('from') || '';
      const to = q.get('to') || '';
      let campaigns = await db.list('meta_campaigns', { company_id: companyId });
      let leads = await db.list('leads', { company_id: companyId });
      if (campaignFilter) {
        campaigns = campaigns.filter((c) => c.name === campaignFilter || c.id === campaignFilter);
        leads = leads.filter((l) => (l.campaign || l.meta_campaign_name) === campaignFilter);
      }
      if (from) leads = leads.filter((l) => !l.lead_date || l.lead_date >= from);
      if (to) leads = leads.filter((l) => !l.lead_date || l.lead_date <= to);
      const spend = campaigns.reduce((s, c) => s + (Number(c.spend) || 0), 0);
      const impressions = campaigns.reduce((s, c) => s + (Number(c.impressions) || 0), 0);
      const clicks = campaigns.reduce((s, c) => s + (Number(c.clicks) || 0), 0);
      const metaLeads = leads.filter((l) => l.source === 'meta_ads');
      const leadsCount = metaLeads.length;
      const contacted = metaLeads.filter((l) => l.stage !== 'novo').length;
      const won = metaLeads.filter((l) => l.stage === 'venda_realizada').length;
      const hasSpend = campaigns.length > 0 && spend > 0;
      return sendJson(res, 200, {
        ok: true,
        spend: hasSpend ? spend : null,
        impressions: impressions > 0 ? impressions : null,
        clicks: clicks > 0 ? clicks : null,
        leads: leadsCount,
        cpm: impressions > 0 && hasSpend ? (spend / impressions) * 1000 : null,
        ctr: impressions > 0 && clicks > 0 ? (clicks / impressions) * 100 : null,
        cost_per_lead: leadsCount > 0 && hasSpend ? spend / leadsCount : null,
        contacted,
        won_sales: won,
        won_sales_value_cents: leads.filter((l) => l.stage === 'venda_realizada').reduce((t, l) => t + (Number(l.value_cents) || 0), 0),
        roas: (hasSpend && leads.some((l) => l.stage === 'venda_realizada')) ? (leads.filter((l) => l.stage === 'venda_realizada').reduce((t, l) => t + (Number(l.value_cents) || 0), 0) / 100) / spend : null,
      });
    }

    // WhatsApp Business — ligação oficial (Cloud API), caixa de entrada e
    // envio direto do CRM. Ver README.md, "Ligar o WhatsApp".
    // GET /api/crm/whatsapp/settings — definições SEM o token.
    if (pathname === '/api/crm/whatsapp/settings') {
      if (method === 'GET') {
        const settings = await getWhatsAppSettings(companyId);
        return sendJson(res, 200, { ok: true, settings: publicWhatsAppSettings(settings), configured: metaAppConfigured() });
      }
      if (method === 'PUT') {
        // Campos manuais (alternativa se o login pelo Facebook falhar):
        // WABA, número e, opcionalmente, o token de utilizador do sistema.
        // O token é guardado encriptado e nunca é devolvido.
        const patch = { company_id: companyId };
        if (body.phone_number !== undefined) patch.phone_number = body.phone_number || null;
        if (body.waba_id !== undefined) patch.waba_id = body.waba_id || null;
        if (body.phone_number_id !== undefined) patch.phone_number_id = body.phone_number_id || null;
        if (body.display_name !== undefined) patch.display_name = body.display_name || null;
        if (body.system_user_token) patch.system_user_token_encrypted = encryptMetaToken(String(body.system_user_token));
        if (body.status !== undefined && ['link_only', 'pending_verification', 'code_sent', 'connected', 'disconnected', 'token_saved'].includes(String(body.status))) patch.status = body.status;
        const settings = await db.upsert('whatsapp_settings', 'company_id', patch);
        return sendJson(res, 200, { ok: true, settings: publicWhatsAppSettings(settings) });
      }
    }
    // POST /api/crm/whatsapp/oauth/start — URL do login do Facebook com os
    // âmbitos do WhatsApp (mesmo modelo do Meta Ads).
    if (method === 'POST' && pathname === '/api/crm/whatsapp/oauth/start') {
      if (!metaAppConfigured()) return sendError(res, 503, 'A app do Meta ainda não está configurada pela Worklab (META_APP_ID / META_APP_SECRET). Fala com a Worklab.');
      const state = crypto.randomBytes(24).toString('hex');
      oauthStates.set(state, { companyId, kind: 'whatsapp', createdAt: Date.now() });
      const qs = new URLSearchParams({
        client_id: process.env.META_APP_ID,
        redirect_uri: whatsappRedirectUri(),
        scope: WA_SCOPES.join(','),
        response_type: 'code', state,
      });
      return sendJson(res, 200, { ok: true, url: 'https://www.facebook.com/' + META_GRAPH_VERSION + '/dialog/oauth?' + qs.toString() });
    }
    // GET /api/crm/whatsapp/wabas — contas do WhatsApp Business (WABA) e
    // números do utilizador ligado (via /me/businesses).
    if (method === 'GET' && pathname === '/api/crm/whatsapp/wabas') {
      const token = await getWhatsAppToken(companyId);
      if (!token) return sendError(res, 401, 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".');
      try {
        const businesses = await graphGet('/me/businesses', token, { fields: 'id,name', limit: 50 });
        const wabas = [];
        for (const b of (businesses.data || [])) {
          const owned = await graphGet('/' + b.id + '/owned_whatsapp_business_accounts', token, { fields: 'id,name', limit: 50 }).catch(() => ({ data: [] }));
          for (const w of (owned.data || [])) {
            const numbers = await graphGet('/' + w.id + '/phone_numbers', token, { fields: 'id,display_phone_number,verified_name,code_verification_status', limit: 50 }).catch(() => ({ data: [] }));
            wabas.push({
              id: w.id, name: w.name || '', business_id: b.id, business_name: b.name || '',
              phone_numbers: (numbers.data || []).map((n) => ({
                id: n.id, display_phone_number: n.display_phone_number || '',
                verified_name: n.verified_name || '', code_verification_status: n.code_verification_status || null,
              })),
            });
          }
        }
        return sendJson(res, 200, { ok: true, wabas });
      } catch (e) { return metaErrorResponse(res, e, 'Não foi possível ler as contas do WhatsApp Business'); }
    }
    // POST /api/crm/whatsapp/select — escolhe a WABA e o número. Subscreve
    // a conta ao webhook (melhor esforço, com o erro visível se falhar).
    if (method === 'POST' && pathname === '/api/crm/whatsapp/select') {
      const token = await getWhatsAppToken(companyId);
      if (!token) return sendError(res, 401, 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".');
      if (!body.waba_id || !body.phone_number_id) return sendError(res, 400, 'Escolhe a conta do WhatsApp Business e o número.');
      let verified = false;
      try {
        const num = await graphGet('/' + body.phone_number_id, token, { fields: 'id,display_phone_number,verified_name,code_verification_status' });
        verified = String(num.code_verification_status || '').toUpperCase() === 'VERIFIED';
      } catch (e) { /* número por verificar: segue para o código */ }
      let webhookError = null;
      try {
        await withTimeout(graphPost('/' + body.waba_id + '/subscribed_apps', token, {}), 15000, 'Tempo esgotado a subscrever a conta ao webhook.');
      } catch (e) { webhookError = metaErrorText(e, 'Não foi possível subscrever a conta do WhatsApp ao webhook'); }
      const settings = await db.upsert('whatsapp_settings', 'company_id', {
        company_id: companyId, waba_id: String(body.waba_id), phone_number_id: String(body.phone_number_id),
        phone_number: body.phone_number || body.display_phone_number || null,
        display_name: body.display_name || body.verified_name || null,
        status: verified ? 'connected' : 'pending_verification',
        verified_at: verified ? new Date().toISOString() : null,
      });
      await db.audit('client:' + companyId, 'escolher_whatsapp', companyId, { waba_id: body.waba_id, phone_number_id: body.phone_number_id });
      return sendJson(res, 200, { ok: true, settings: publicWhatsAppSettings(settings), verified, webhook_error: webhookError });
    }
    // POST /api/crm/whatsapp/request-code — pede o código de verificação.
    // O código chega NUMA MENSAGEM DE WHATSAPP para o número
    // (code_method=WHATSAPP), nunca por SMS.
    if (method === 'POST' && pathname === '/api/crm/whatsapp/request-code') {
      const settings = await getWhatsAppSettings(companyId);
      if (!settings || !settings.phone_number_id) return sendError(res, 400, 'Escolhe primeiro a conta do WhatsApp Business e o número.');
      const token = await getWhatsAppToken(companyId);
      if (!token) return sendError(res, 401, 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".');
      try {
        await withTimeout(waPostJson('/' + settings.phone_number_id + '/request_code', token, { messaging_product: 'whatsapp', code_method: 'WHATSAPP', language: 'pt_BR' }), 20000, 'Tempo esgotado a pedir o código ao Meta.');
        await db.upsert('whatsapp_settings', 'company_id', { company_id: companyId, status: 'code_sent', code_sent_at: new Date().toISOString() });
        return sendJson(res, 200, { ok: true, message: 'O código foi enviado numa mensagem de WhatsApp para ' + (settings.phone_number || 'o número ligado') + '. Não chega por SMS — abre o WhatsApp nesse número e copia o código de 6 dígitos.' });
      } catch (e) { return metaErrorResponse(res, e, 'Não foi possível pedir o código de verificação'); }
    }
    // POST /api/crm/whatsapp/verify-code — verifica o código e liga o número.
    if (method === 'POST' && pathname === '/api/crm/whatsapp/verify-code') {
      const code = String(body.code || '').replace(/\D/g, '');
      if (code.length !== 6) return sendError(res, 400, 'O código tem 6 dígitos. Confere a mensagem que chegou no WhatsApp.');
      const settings = await getWhatsAppSettings(companyId);
      if (!settings || !settings.phone_number_id) return sendError(res, 400, 'Escolhe primeiro a conta do WhatsApp Business e o número.');
      const token = await getWhatsAppToken(companyId);
      if (!token) return sendError(res, 401, 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".');
      try {
        await withTimeout(waPostJson('/' + settings.phone_number_id + '/verify_code', token, { messaging_product: 'whatsapp', code }), 20000, 'Tempo esgotado a verificar o código.');
        const updated = await db.upsert('whatsapp_settings', 'company_id', { company_id: companyId, status: 'connected', verified_at: new Date().toISOString() });
        await db.audit('client:' + companyId, 'verificar_whatsapp', companyId, {});
        return sendJson(res, 200, { ok: true, settings: publicWhatsAppSettings(updated), message: 'Número verificado. O WhatsApp está ligado — as mensagens novas vão aparecer aqui.' });
      } catch (e) {
        return sendError(res, 502, metaErrorText(e, 'Não foi possível verificar o código') + ' Confere o código que chegou no WhatsApp (não por SMS) e, se já expirou, pede outro código.');
      }
    }
    // POST /api/crm/whatsapp/disconnect — apaga o token e desliga.
    if (method === 'POST' && pathname === '/api/crm/whatsapp/disconnect') {
      await db.upsert('whatsapp_settings', 'company_id', { company_id: companyId, system_user_token_encrypted: null, status: 'disconnected' });
      await db.audit('client:' + companyId, 'desligar_whatsapp', companyId, {});
      return sendJson(res, 200, { ok: true });
    }
    // GET /api/crm/whatsapp/templates — modelos aprovados da conta (para
    // responder fora da janela de 24 h). Sem conta, só o hello_world.
    if (method === 'GET' && pathname === '/api/crm/whatsapp/templates') {
      const settings = await getWhatsAppSettings(companyId);
      if (!settings || !settings.waba_id) return sendJson(res, 200, { ok: true, templates: [{ name: 'hello_world', language: 'pt_BR', status: 'APPROVED', category: 'UTILITY' }] });
      const token = await getWhatsAppToken(companyId);
      if (!token) return sendError(res, 401, 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".');
      try {
        const data = await graphGet('/' + settings.waba_id + '/message_templates', token, { fields: 'name,language,status,category', limit: 100 });
        const templates = (data.data || []).filter((t) => String(t.status || '').toUpperCase() === 'APPROVED').map((t) => ({ name: t.name, language: t.language || 'pt_BR', status: t.status, category: t.category || null }));
        return sendJson(res, 200, { ok: true, templates });
      } catch (e) { return metaErrorResponse(res, e, 'Não foi possível ler os modelos de mensagem'); }
    }
    // GET /api/crm/whatsapp/diagnose — "Testar ligação", passo a passo:
    // app configurada, token, conta/número, número verificado e conta
    // subscrita ao webhook.
    if (method === 'GET' && pathname === '/api/crm/whatsapp/diagnose') {
      const steps = [];
      const settings = await getWhatsAppSettings(companyId);
      if (!metaAppConfigured()) {
        steps.push({ key: 'app', label: 'App do Meta configurada', ok: false, detail: 'A app do Meta ainda não está configurada pela Worklab (META_APP_ID / META_APP_SECRET).' });
        return sendJson(res, 200, { ok: true, steps });
      }
      steps.push({ key: 'app', label: 'App do Meta configurada', ok: true, detail: 'META_APP_ID e META_APP_SECRET configurados no servidor.' });
      const token = await getWhatsAppToken(companyId);
      if (!token) {
        steps.push({ key: 'token', label: 'Ligação com o Facebook', ok: false, detail: 'WhatsApp não ligado. Clica em "Conectar com o WhatsApp".' });
        return sendJson(res, 200, { ok: true, steps });
      }
      steps.push({ key: 'token', label: 'Ligação com o Facebook', ok: true, detail: 'Token do WhatsApp guardado (encriptado).' });
      if (!settings || !settings.waba_id || !settings.phone_number_id) {
        steps.push({ key: 'number', label: 'Conta e número escolhidos', ok: false, detail: 'Falta escolher a conta do WhatsApp Business e o número.' });
        return sendJson(res, 200, { ok: true, steps });
      }
      steps.push({ key: 'number', label: 'Conta e número escolhidos', ok: true, detail: (settings.display_name || settings.phone_number || settings.phone_number_id) + ' · WABA ' + settings.waba_id });
      try {
        const num = await graphGet('/' + settings.phone_number_id, token, { fields: 'code_verification_status,display_phone_number' });
        const verified = String(num.code_verification_status || '').toUpperCase() === 'VERIFIED';
        steps.push({ key: 'verified', label: 'Número verificado', ok: verified, detail: verified ? 'Número verificado no WhatsApp.' : 'Número ainda por verificar. Pede o código no WhatsApp e verifica-o aqui — o código chega numa mensagem de WhatsApp, não por SMS.' });
      } catch (e) { steps.push({ key: 'verified', label: 'Número verificado', ok: false, detail: metaErrorText(e, 'Não foi possível verificar o número') }); }
      try {
        const subs = await graphGet('/' + settings.waba_id + '/subscribed_apps', token, {});
        const mine = (subs.data || []).find((a) => String(a.id) === String(process.env.META_APP_ID));
        steps.push({ key: 'subscribed', label: 'Conta subscrita ao webhook', ok: Boolean(mine), detail: mine ? 'A conta está subscrita à app WORKHUB — as mensagens novas chegam ao CRM.' : 'A conta NÃO está subscrita à app WORKHUB. Volta a clicar em "Guardar número" para subscrever.' });
      } catch (e) { steps.push({ key: 'subscribed', label: 'Conta subscrita ao webhook', ok: false, detail: 'Não foi possível verificar: ' + metaErrorText(e, 'Erro do Meta') }); }
      return sendJson(res, 200, { ok: true, steps, status: settings.status || null });
    }
    // GET /api/crm/whatsapp/conversations — com última mensagem, janela de
    // 24 h e não lidas. POST — criar conversa manual.
    if (pathname === '/api/crm/whatsapp/conversations') {
      if (method === 'GET') {
        const convs = await db.list('whatsapp_conversations', { company_id: companyId });
        const out = [];
        for (const c of convs) {
          const msgs = await db.list('whatsapp_messages', { conversation_id: c.id }).catch(() => []);
          const last = msgs[0] || null; // list ordena created_at desc
          out.push({
            ...c,
            last_message: last ? last.body : null,
            last_message_at: last ? last.created_at : (c.updated_at || c.created_at),
            last_message_direction: last ? last.direction : null,
            window_open: waWindowOpen(c),
            window_until: waWindowUntil(c),
          });
        }
        return sendJson(res, 200, { ok: true, conversations: out });
      }
      if (method === 'POST') {
        if (!body.phone && !body.contact_name) return sendError(res, 400, 'Informe phone ou contact_name.');
        if (body.lead_id) {
          const lead = await db.get('leads', body.lead_id);
          if (!lead || lead.company_id !== companyId) return sendError(res, 404, 'Lead não encontrado.');
        }
        const conv = await db.insert('whatsapp_conversations', { company_id: companyId, lead_id: body.lead_id || null, contact_name: body.contact_name || '', phone: cleanPhone(body.phone) || body.phone || '' });
        return sendJson(res, 201, { ok: true, conversation: conv });
      }
    }
    // GET/POST /api/crm/whatsapp/conversations/:id/messages — histórico e
    // envio oficial pelo CRM (texto livre dentro da janela de 24 h; fora
    // dela, só modelo aprovado — ou o botão wa.me, sem esta regra).
    if (parts.length >= 5 && parts[2] === 'whatsapp' && parts[3] === 'conversations' && parts[5] === 'messages') {
      const convId = parts[4];
      const conv = await db.get('whatsapp_conversations', convId);
      if (!conv || conv.company_id !== companyId) return sendError(res, 404, 'Conversa não encontrada.');
      if (method === 'GET') {
        const msgs = await db.list('whatsapp_messages', { conversation_id: convId });
        if (Number(conv.unread_count || 0) > 0) await db.update('whatsapp_conversations', convId, { unread_count: 0 }).catch(() => {});
        return sendJson(res, 200, { ok: true, messages: msgs.reverse(), window_open: waWindowOpen(conv), window_until: waWindowUntil(conv) });
      }
      if (method === 'POST') {
        if (!body.body && !body.template_name) return sendError(res, 400, 'Escreve a mensagem ou escolhe um modelo aprovado.');
        const settings = await getWhatsAppSettings(companyId);
        if (!settings || settings.status !== 'connected' || !settings.phone_number_id) {
          return sendError(res, 503, 'O WhatsApp ainda não está ligado. Liga-o acima (o código chega no WhatsApp) ou usa o botão "Abrir no WhatsApp", que abre a conversa na aplicação.');
        }
        const token = await getWhatsAppToken(companyId);
        if (!token) return sendError(res, 503, 'O WhatsApp ainda não está ligado. Liga-o acima ou usa o botão "Abrir no WhatsApp".');
        const open = waWindowOpen(conv);
        const templateName = body.template_name || null;
        let payload; let kind;
        if (templateName) {
          kind = 'template';
          payload = { messaging_product: 'whatsapp', to: conv.phone, type: 'template', template: { name: templateName, language: { code: WA_TEMPLATE_LANGUAGE } } };
        } else if (open) {
          kind = 'text';
          payload = { messaging_product: 'whatsapp', to: conv.phone, type: 'text', text: { preview_url: false, body: body.body } };
        } else {
          return sendError(res, 403, 'A janela de 24 horas fechou (última mensagem do cliente há mais de 24 h). Já não dá para enviar texto livre pelo CRM: escolhe um modelo aprovado acima, ou abre a conversa no WhatsApp normal, no telemóvel, onde não há esta regra.');
        }
        try {
          const sent = await withTimeout(waPostJson('/' + settings.phone_number_id + '/messages', token, payload), 20000, 'Tempo esgotado a enviar a mensagem.');
          const waId = (sent.messages && sent.messages[0] && sent.messages[0].id) || null;
          const msg = await db.insert('whatsapp_messages', {
            conversation_id: convId, direction: 'out',
            body: templateName ? ('[Modelo: ' + templateName + ']') : body.body,
            wa_message_id: waId, status: 'sent', kind, template_name: templateName,
          });
          await db.update('whatsapp_conversations', convId, { updated_at: new Date().toISOString() }).catch(() => {});
          return sendJson(res, 201, { ok: true, message: msg, wa_message_id: waId });
        } catch (e) { return metaErrorResponse(res, e, 'Não foi possível enviar a mensagem'); }
      }
    }
    if (pathname === '/api/crm/whatsapp/quick-replies') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, quick_replies: await db.list('whatsapp_quick_replies', { company_id: companyId }) });
      if (method === 'POST') {
        if (!body.title || !body.body) return sendError(res, 400, 'title e body são obrigatórios.');
        const qr = await db.insert('whatsapp_quick_replies', { company_id: companyId, title: body.title, body: body.body });
        return sendJson(res, 201, { ok: true, quick_reply: qr });
      }
    }
    if (method === 'DELETE' && parts.length === 5 && parts[2] === 'whatsapp' && parts[3] === 'quick-replies') {
      const qr = await db.get('whatsapp_quick_replies', parts[4]);
      if (!qr || qr.company_id !== companyId) return sendError(res, 404, 'Resposta rápida não encontrada.');
      await db.remove('whatsapp_quick_replies', parts[4]);
      return sendJson(res, 200, { ok: true });
    }

    // Projetos e tarefas — Etapa 01.1 (segurança): um cliente só vê e só
    // altera projetos DA SUA empresa. Projetos internos da agência têm
    // company_id = NULL e NÃO são devolvidos a clientes (antes, qualquer
    // cliente autenticado lia as tarefas internas e podia alterá-las).
    // A criação de projetos internos passa para /api/internal/* (Etapa 01.3);
    // aqui o cliente só cria projetos da sua empresa.
    if (pathname === '/api/crm/projects') {
      if (method === 'GET') return sendJson(res, 200, { ok: true, projects: await db.list('projects', { company_id: companyId }) });
      if (method === 'POST') {
        if (!body.title) return sendError(res, 400, 'title é obrigatório.');
        if (body.contract_id) {
          const contract = await db.get('contracts', body.contract_id);
          if (contract && contract.company_id && contract.company_id !== companyId) return sendError(res, 403, 'Contrato de outra empresa.');
        }
        const project = await db.insert('projects', { title: body.title, company_id: companyId, contract_id: body.contract_id || null, status: body.status || 'active' });
        return sendJson(res, 201, { ok: true, project });
      }
    }
    if (parts.length >= 4 && parts[2] === 'projects' && parts[3]) {
      const projectId = parts[3];
      const project = await db.get('projects', projectId);
      if (!project || project.company_id !== companyId) return sendError(res, 404, 'Projeto não encontrado.');
      if (pathname === `/api/crm/projects/${projectId}/tasks`) {
        if (method === 'GET') return sendJson(res, 200, { ok: true, tasks: (await db.list('tasks', { project_id: projectId })).filter((t) => (t.visibility || 'client') !== 'internal' && !t.archived_at) });
        if (method === 'POST') {
          if (!body.title) return sendError(res, 400, 'title é obrigatório.');
          const task = await db.insert('tasks', { project_id: projectId, company_id: companyId, title: body.title, status: body.status || 'todo', priority: body.priority || 'medium', assignee_id: body.assignee_id || null, due_date: body.due_date || null, visibility: 'client' });
          return sendJson(res, 201, { ok: true, task });
        }
      }
      if (method === 'POST' && parts.length === 5 && parts[4] === 'apply-template') {
        const template = body.template;
        if (!PROJECT_TEMPLATES[template]) return sendError(res, 400, 'template inválido. Use trafego, social, landing ou audiovisual.');
        const existing = await db.list('tasks', { project_id: projectId });
        const existingTitles = new Set(existing.map((t) => t.title));
        let created = 0, skipped = 0;
        for (const title of PROJECT_TEMPLATES[template]) {
          if (existingTitles.has(title)) { skipped++; continue; }
          await db.insert('tasks', { project_id: projectId, company_id: companyId, title, status: 'todo', priority: 'medium', assignee_id: null, due_date: null, visibility: 'client' });
          created++;
        }
        return sendJson(res, 200, { ok: true, created, skipped });
      }
    }
    // POST /api/crm/projects/:id/tasks/:taskId/status (7 segmentos)
    if (method === 'POST' && parts.length === 7 && parts[2] === 'projects' && parts[4] === 'tasks' && parts[6] === 'status') {
      const project = await db.get('projects', parts[3]);
      if (!project || project.company_id !== companyId) return sendError(res, 404, 'Projeto não encontrado.');
      const task = await db.get('tasks', parts[5]);
      if (!task || task.project_id !== parts[3] || (task.visibility || 'client') === 'internal') return sendError(res, 404, 'Tarefa não encontrada.');
      if (!['todo', 'doing', 'review', 'done'].includes(body.status)) return sendError(res, 400, 'status inválido.');
      const updated = await db.update('tasks', parts[5], { status: body.status });
      return sendJson(res, 200, { ok: true, task: updated });
    }

    // Membros internos (equipa da agência) — Etapa 01.1 (segurança): NÃO são
    // dados do CRM do cliente. Antes, qualquer cliente autenticado podia ler
    // a lista completa e até criar membros internos. Agora o endpoint devolve
    // 403 ao cliente; a gestão de membros internos passa para o painel do
    // dono / âmbito interno (Etapa 01.2). O frontend do cliente trata o 403
    // como lista vazia (já fazia `.catch(() => [])`).
    if (pathname === '/api/crm/internal-members') {
      return sendError(res, 403, 'Membros internos só no painel do dono.');
    }

    return sendError(res, 404, 'Rota do CRM não encontrada.');
  }

  // --- Arquivos estáticos (frontend) -----------------------------------------
  if (method === 'GET' || method === 'HEAD') return serveStatic(req, res, pathname);
  return sendError(res, 404, 'Rota não encontrada.');
}

// ---------------------------------------------------------------------------
// Inicialização
// ---------------------------------------------------------------------------
async function start() {
  await db.init();
  console.log(`[db] Modo: ${db.isPostgres() ? 'Postgres (DATABASE_URL)' : 'JSON local ./data/workhub-data.json — APENAS DESENVOLVIMENTO'}`);
  if (!db.isPostgres()) console.log('[db] AVISO: em produção no Railway, configure DATABASE_URL.');
  // PIN inicial do dono: só cria se ainda não existir dono.
  const existingPin = await db.getOwnerPinHash();
  if (!existingPin && process.env.OWNER_PIN) {
    await db.setOwnerPinHash(hashSecret(process.env.OWNER_PIN));
    console.log('[auth] PIN do dono criado a partir de OWNER_PIN.');
  } else if (!existingPin) {
    console.log('[auth] AVISO: nenhum PIN do dono configurado (defina OWNER_PIN). Login do dono indisponível.');
  }
  await seedDemoIfEmpty();
  // Etapa 01.3: departamentos/modelos iniciais + recorrências no backend
  // (sem depender do navegador; geração idempotente por ocorrência).
  await ensureOpsSeed().catch((e) => console.error('[ops] seed falhou:', e.message));
  await generateRecurrences().catch((e) => console.error('[ops] recorrências falharam:', e.message));
  setInterval(() => { generateRecurrences().catch((e) => console.error('[ops] recorrências falharam:', e.message)); }, 60 * 1000).unref();

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error('[server]', err);
      if (!res.headersSent) sendError(res, 500, 'Erro interno do servidor.');
    });
  });
  server.listen(PORT, () => console.log(`[server] WorkHub a ouvir na porta ${PORT}`));
}

if (require.main === module) start().catch((err) => { console.error(err); process.exit(1); });
module.exports = { handleRequest, start };
