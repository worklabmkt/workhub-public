/* WorkHub by WorkLab — frontend público (vanilla JS, sem framework, sem CDN)
   Contrato da API: ver tarefa. Nenhum dado é inventado: se a API falhar ou
   devolver null, mostra-se o erro / "—" com a explicação do que falta. */
(function () {
  'use strict';

  /* ---------- Constantes ---------- */
  var STAGES = [
    ['novo', 'Novo'], ['em_atendimento', 'Contactado'], ['qualificado', 'Qualificado'],
    ['proposta_enviada', 'Proposta'], ['em_negociacao', 'Negociação'],
    ['venda_realizada', 'Ganho'], ['perdido', 'Perdido']
  ];
  var SOURCE_LABEL = { meta_ads: 'Meta Ads', whatsapp: 'WhatsApp', indicacao: 'Indicação', manual: 'Manual' };
  function sourceLabel(v) { return SOURCE_LABEL[v] || v || '—'; }
  function relTime(v) {
    if (!v) return '';
    var d = new Date(v); if (isNaN(d)) return '';
    var now = new Date();
    var day = function (x) { var y = new Date(x); y.setHours(0, 0, 0, 0); return y; };
    var diffDays = Math.round((day(d) - day(now)) / 86400000);
    var hm = d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
    if (diffDays === 0) return 'hoje às ' + hm;
    if (diffDays === -1) return 'ontem às ' + hm;
    if (diffDays === 1) return 'amanhã às ' + hm;
    if (diffDays < -1) return 'há ' + (-diffDays) + ' dia(s)';
    return 'em ' + diffDays + ' dia(s)';
  }
  var STAGE_LABEL = {}; STAGES.forEach(function (s) { STAGE_LABEL[s[0]] = s[1]; });
  var STAGE_COLOR = { novo: '#4a7fb5', em_atendimento: '#7c6bb0', qualificado: '#b08a3c', proposta_enviada: '#c5a36b', em_negociacao: '#c77b3f', venda_realizada: '#2e7d4f', perdido: '#b3372e' };
  function initials(name) {
    var parts = String(name || '?').trim().split(/\s+/);
    return (parts[0].charAt(0) + (parts.length > 1 ? parts[parts.length - 1].charAt(0) : '')).toUpperCase();
  }
  function moneyShort(v) {
    if (v == null || isNaN(Number(v))) return '—';
    var n = Number(v);
    if (n === 0) return 'R$ 0';
    if (n >= 1000000) return 'R$ ' + (n / 1000000).toLocaleString('pt-BR', { maximumFractionDigits: 2 }) + ' mi';
    if (n >= 1000) return 'R$ ' + Math.round(n / 1000) + ' mil';
    return money(n);
  }
  function bindRowMenus(root) {
    $all('[data-menu-btn]', root).forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        var menu = btn.parentElement.querySelector('.row-menu');
        var wasHidden = !menu || menu.hidden;
        $all('.row-menu', root).forEach(function (m) { m.hidden = true; });
        if (menu) menu.hidden = !wasHidden;
      });
    });
  }
  var TASK_STATUSES = [['todo', 'Por fazer'], ['doing', 'Em curso'], ['review', 'Em revisão'], ['done', 'Concluído']];
  var TASK_LABEL = {}; TASK_STATUSES.forEach(function (s) { TASK_LABEL[s[0]] = s[1]; });
  var TEMPLATES = [['trafego', 'Onboarding — Tráfego pago'], ['social', 'Onboarding — Social media'], ['landing', 'Onboarding — Landing page'], ['audiovisual', 'Onboarding — Audiovisual']];

  var session = { token: null, scope: null, company: null, user: null };

  /* ---------- Utilitários ---------- */
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function money(v) {
    if (v == null || v === '' || isNaN(Number(v))) return '—';
    return 'R$ ' + Number(v).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  function num(v) {
    if (v == null || v === '' || isNaN(Number(v))) return '—';
    return Number(v).toLocaleString('pt-BR');
  }
  function metric(v, missing) {
    if (v == null || v === '') return '<span title="' + esc(missing) + '">—</span>';
    return esc(v);
  }
  function fmtDate(v) {
    if (!v) return '—';
    var d = new Date(v);
    return isNaN(d) ? esc(v) : d.toLocaleDateString('pt-BR');
  }
  function fmtDateTime(v) {
    if (!v) return '—';
    var d = new Date(v);
    return isNaN(d) ? esc(v) : d.toLocaleString('pt-BR');
  }
  function emptyState(title, text) {
    return '<div class="empty"><strong>' + esc(title) + '</strong>' + esc(text) + '</div>';
  }
  function loadingHtml(text) { return '<div class="loading">' + esc(text || 'A carregar…') + '</div>'; }
  function toast(msg, isError) {
    var t = $('#toast'); if (!t) return;
    t.textContent = msg; t.classList.toggle('error', !!isError); t.hidden = false;
    clearTimeout(t._timer); t._timer = setTimeout(function () { t.hidden = true; }, 6000);
  }
  function showError(msg) { toast(msg, true); }
  function phoneDigits(p) { return String(p || '').replace(/\D/g, ''); }

  /* ---------- API ---------- */
  async function api(path, options) {
    options = options || {};
    var headers = { 'Content-Type': 'application/json' };
    if (session.token) headers['Authorization'] = 'Bearer ' + session.token;
    var res;
    try {
      res = await fetch(path, {
        method: options.method || 'GET',
        headers: headers,
        body: options.body ? JSON.stringify(options.body) : undefined
      });
    } catch (e) {
      throw new Error('Não foi possível ligar ao servidor. Verifica a ligação e tenta novamente. (' + e.message + ')');
    }
    var data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      var msg = (data && (data.error || data.message)) || ('Erro ' + res.status + ' ao comunicar com o servidor.');
      throw new Error(msg);
    }
    return data;
  }
  function get(path) { return api(path); }
  function post(path, body) { return api(path, { method: 'POST', body: body || {} }); }
  function put(path, body) { return api(path, { method: 'PUT', body: body || {} }); }
  function del(path) { return api(path, { method: 'DELETE' }); }

  /* ---------- Autenticação ---------- */
  function saveToken(token, scope, company, user) {
    session.token = token; session.scope = scope || null; session.company = company || null; session.user = user || null;
    try {
      localStorage.setItem('workhub_token', token);
      localStorage.setItem('workhub_scope', scope || '');
      if (company) localStorage.setItem('workhub_company', JSON.stringify(company));
    } catch (e) { /* armazenamento indisponível: a sessão dura só nesta página */ }
  }
  function clearSession() {
    session = { token: null, scope: null, company: null, user: null };
    try {
      localStorage.removeItem('workhub_token'); localStorage.removeItem('workhub_scope'); localStorage.removeItem('workhub_company');
      localStorage.removeItem('workhub_owner_token'); localStorage.removeItem('workhub_impersonating');
    } catch (e) {}
  }
  function isImpersonating() {
    try { return localStorage.getItem('workhub_impersonating') === '1'; } catch (e) { return false; }
  }
  async function openCompanyCrm(companyId) {
    try {
      var r = await post('/api/owner/companies/' + encodeURIComponent(companyId) + '/open', {});
      try {
        localStorage.setItem('workhub_owner_token', session.token);
        localStorage.setItem('workhub_impersonating', '1');
      } catch (e) {}
      saveToken(r.token, 'client', r.company || null);
      try { localStorage.setItem('workhub_impersonating', '1'); } catch (e) {}
      location.hash = '#/crm';
      showShell();
      toast('CRM de ' + (r.company ? r.company.name : 'empresa') + ' aberto.');
    } catch (e) { showError(e.message); }
  }
  async function backToOwner() {
    try {
      var ownerToken = localStorage.getItem('workhub_owner_token');
      if (ownerToken) {
        try { await post('/api/auth/logout', {}); } catch (e) {}
        localStorage.removeItem('workhub_impersonating');
        saveToken(ownerToken, 'owner', null);
        localStorage.removeItem('workhub_owner_token');
        localStorage.removeItem('workhub_company');
        location.hash = '#/owner';
        showShell();
        return;
      }
    } catch (e) {}
    clearSession(); showLogin();
  }
  function loadStoredSession() {
    try {
      var t = localStorage.getItem('workhub_token');
      if (!t) return false;
      session.token = t; session.scope = localStorage.getItem('workhub_scope') || null;
      var c = localStorage.getItem('workhub_company');
      session.company = c ? JSON.parse(c) : null;
      return true;
    } catch (e) { return false; }
  }
  async function checkMe() {
    try {
      var me = await get('/api/auth/me');
      if (me && me.scope) session.scope = me.scope;
      if (me && me.company) session.company = me.company;
      if (me && me.user) session.user = me.user;
      return true;
    } catch (e) { return false; }
  }
  async function logout() {
    try { await post('/api/auth/logout', {}); } catch (e) { /* sair na mesma */ }
    clearSession(); showLogin();
  }

  /* ---------- Navegação ---------- */
  // Menu interno reorganizado (01.5): Gestão da agência / Marketing e
  // inteligência / Administração — só itens reais, sem duplicados nem
  // links para funcionalidades inexistentes (Banco de ideias, Produção de
  // conteúdo e Calendário editorial vivem como "Em breve" no AI Studio).
  var OWNER_NAV = [
    { section: 'Gestão da agência' },
    { hash: '#/owner', label: 'Painel', view: 'owner-dashboard', icon: '▦' },
    { hash: '#/owner/rotina', label: 'Minha Rotina', view: 'internal-routine', icon: '◷' },
    { hash: '#/owner/operacao', label: 'Central de Tarefas e Projetos', view: 'internal-projects', icon: '▤' },
    { hash: '#/owner/empresas', label: 'Clientes', view: 'owner-companies', icon: '◎' },
    { hash: '#/owner/colaboradores', label: 'Equipe', view: 'owner-team', icon: '◉' },
    { hash: '#/owner/contratos', label: 'Contratos', view: 'owner-finance', icon: '▭' },
    { hash: '#/owner/financeiro', label: 'Financeiro', view: 'owner-finance', icon: '◐' },
    { section: 'Marketing e inteligência' },
    { hash: '#/owner/ai-studio', label: 'WorkLab AI Studio', view: 'internal-ai', icon: '◈' },
  ];
  // Menu do colaborador: só módulos autorizados (o backend valida outra vez;
  // esconder o menu nunca é a única proteção).
  function internalNav() {
    var perms = (session.user && (session.user.effective_permissions || session.user.permissions)) || [];
    function can(m) { return perms.indexOf(m + ':read') >= 0 || perms.indexOf(m + ':write') >= 0; }
    var nav = [{ section: 'Gestão da agência' }];
    if (can('tarefas')) nav.push({ hash: '#/interno/rotina', label: 'Minha Rotina', view: 'internal-routine', icon: '◷' });
    if (can('crm')) nav.push({ hash: '#/interno', label: 'Visão geral', view: 'internal-overview', icon: '▦' });
    if (can('projetos') || can('tarefas')) nav.push({ hash: '#/interno/projetos', label: 'Central de Tarefas e Projetos', view: 'internal-projects', icon: '▤' });
    if (can('clientes')) nav.push({ hash: '#/interno/clientes', label: 'Clientes', view: 'internal-companies', icon: '◎' });
    if (can('contratos')) nav.push({ hash: '#/interno/contratos', label: 'Contratos', view: 'internal-contracts', icon: '▭' });
    if (can('financeiro')) nav.push({ hash: '#/interno/financeiro', label: 'Financeiro', view: 'internal-finance', icon: '◐' });
    if (can('relatorios')) nav.push({ hash: '#/interno/relatorios', label: 'Relatórios', view: 'internal-reports', icon: '▥' });
    if (can('ai_studio')) { nav.push({ section: 'Marketing e inteligência' });
      nav.push({ hash: '#/interno/ai-studio', label: 'WorkLab AI Studio', view: 'internal-ai', icon: '◈' }); }
    if (!nav.some(function (i) { return i.hash; })) nav.push({ hash: '#/interno', label: 'Minha conta', view: 'internal-overview', icon: '○' });
    return nav;
  }
  // Menu do cliente: SÓ as opções do próprio CRM. Painel do dono, Empresas
  // e Contratos/Financeiro do dono nunca aparecem aqui — são exclusivos do
  // OWNER_NAV (login com PIN). "Projetos" não está no menu do cliente: são
  // projetos internos da agência (o render continua no código, mas a rota
  // #/crm/projetos redireciona para a Visão geral). A Empresa do cliente
  // mostra só os dados dele — o isolamento é feito no servidor por sessão.
  var CLIENT_NAV = [
    { section: 'CRM' },
    { hash: '#/crm', label: 'Visão geral', view: 'dashboard', icon: '▦' },
    { hash: '#/crm/funil', label: 'Funil', view: 'funnel', icon: '▤' },
    { hash: '#/crm/leads', label: 'Leads', view: 'leads', icon: '◎' },
    { hash: '#/crm/agenda', label: 'Agenda', view: 'agenda', badge: 'agenda', icon: '◷' },
    { hash: '#/crm/whatsapp', label: 'WhatsApp', view: 'whatsapp', icon: '✆' },
    { section: 'Comercial' },
    { hash: '#/crm/meta', label: 'Meta Ads', view: 'meta', icon: '◈' },
    { hash: '#/crm/relatorios', label: 'Relatórios', view: 'reports', icon: '▥' },
    { section: 'Gestão' },
    { hash: '#/crm/equipa', label: 'Equipa', view: 'team', icon: '◉' },
    { section: 'Configurações' },
    { hash: '#/crm/empresa', label: 'Empresa', view: 'company', icon: '⚙' },
    { hash: '#/crm/conta', label: 'Minha conta', view: 'account', icon: '○' }
  ];
  var agendaBadgeCount = 0;
  function navForScope() { return session.scope === 'owner' ? OWNER_NAV : (session.scope === 'internal' ? internalNav() : CLIENT_NAV); }
  function defaultHash() { return session.scope === 'owner' ? '#/owner' : (session.scope === 'internal' ? (internalNav().find(function(i){return i.hash;}) || {}).hash || '#/interno' : '#/crm'); }

  function showLogin() {
    $('#login-screen').hidden = false; $('#shell').hidden = true;
    $('#login-error').hidden = true;
  }
  function showShell() {
    $('#login-screen').hidden = true; $('#shell').hidden = false;
    var nav = navForScope();
    $('#sidebar-nav').innerHTML = nav.map(function (item) {
      if (item.section) return '<div class="nav-section">' + esc(item.section) + '</div>';
      var badge = (item.badge === 'agenda' && agendaBadgeCount > 0) ? '<span class="nav-badge">' + agendaBadgeCount + '</span>' : '';
      return '<a href="' + item.hash + '" data-view="' + item.view + '"' + (item.icon ? ' title="' + esc(item.label) + '"' : '') + '>' + (item.icon ? '<span class="nav-ico" aria-hidden="true">' + esc(item.icon) + '</span>' : '') + '<span class="nav-lbl">' + esc(item.label) + '</span>' + badge + '</a>';
    }).join('');
    var newLeadBtn = $('#btn-new-lead-sidebar');
    if (newLeadBtn) {
      newLeadBtn.hidden = session.scope !== 'client';
      newLeadBtn.onclick = function () { location.hash = '#/crm/leads'; openLeadForm(null); };
    }
    $('#sidebar-who').innerHTML = session.scope === 'owner'
      ? '<strong>Worklab</strong>Área do dono · gestão geral'
      : (session.scope === 'internal'
        ? '<strong>' + esc(session.user ? session.user.name : 'Colaborador') + '</strong>' + esc((session.user && session.user.department) || 'Equipa WorkLab')
        : '<strong>' + esc(session.company ? session.company.name : 'Cliente') + '</strong>CRM da empresa');
    var backBtn = $('#btn-back-owner');
    if (backBtn) backBtn.hidden = !isImpersonating();
    try { $('#shell').classList.toggle('collapsed', localStorage.getItem('workhub_sidebar_collapsed') === '1'); } catch (e) {}
    updateTopbar();
    if (!location.hash || location.hash === '#/' || location.hash === '#') location.hash = defaultHash();
    route();
  }
  function setActiveNav(view) {
    var hash = (location.hash || '').split('?')[0];
    $all('#sidebar-nav a').forEach(function (a) { a.classList.toggle('active', a.getAttribute('href') === hash); });
  }
  function refreshAgendaBadge() {
    var a = document.querySelector('#sidebar-nav a[data-view="agenda"]');
    if (!a) return;
    var b = a.querySelector('.nav-badge');
    if (agendaBadgeCount > 0) { if (b) b.textContent = agendaBadgeCount; else a.insertAdjacentHTML('beforeend', ' <span class="nav-badge">' + agendaBadgeCount + '</span>'); }
    else if (b) b.remove();
    updateBellDot();
  }


  /* ---------- Topbar: empresa, pesquisa, notificações, perfil ---------- */
  function updateTopbar() {
    var nameEl = document.querySelector('#topbar-company .name');
    var isOwner = session.scope === 'owner';
    var name = isOwner ? 'Worklab' : (session.scope === 'internal' ? (session.user ? session.user.name : 'Colaborador') : (session.company ? session.company.name : 'Cliente'));
    if (nameEl) nameEl.textContent = name;
    var search = $('#topbar-search');
    if (search) search.placeholder = isOwner ? 'Pesquisar empresas…' : 'Pesquisar leads…';
    var pName = $('#topbar-profile-name'), pRole = $('#topbar-profile-role'), pAv = $('#topbar-avatar');
    if (pName) pName.textContent = name;
    if (pRole) pRole.textContent = isOwner ? 'Área do dono' : (session.scope === 'internal' ? 'Equipa WorkLab' : 'CRM da empresa');
    if (pAv) pAv.textContent = initials(name);
    updateBellDot();
    if (isOwner || session.scope === 'internal') {
      get('/api/internal/notifications?unread=true&limit=1').then(function (nr) {
        updateBellDot(nr.unread || 0);
      }).catch(function () {});
    }
  }
  function updateBellDot(count) {
    var dot = $('#topbar-bell-dot');
    if (!dot) return;
    var n = count != null ? count : (session.scope === 'owner' ? 0 : agendaBadgeCount);
    dot.hidden = !(n > 0);
  }
  async function toggleNotifPanel() {
    var panel = $('#topbar-notif'); if (!panel) return;
    var bell = $('#topbar-bell');
    if (!panel.hidden) { panel.hidden = true; if (bell) bell.setAttribute('aria-expanded', 'false'); return; }
    panel.innerHTML = '<div class="notif-head">Notificações</div><div class="notif-item">A carregar…</div>';
    panel.hidden = false; if (bell) bell.setAttribute('aria-expanded', 'true');
    try {
      if (session.scope === 'owner' || session.scope === 'internal') {
        var nr = await get('/api/internal/notifications?unread=true&limit=10');
        var nlist = nr.notifications || [];
        updateBellDot(nr.unread || 0);
        var routineHash = session.scope === 'owner' ? '#/owner/rotina' : '#/interno/rotina';
        panel.innerHTML = '<div class="notif-head">Notificações internas (' + (nr.unread || 0) + ' não lidas)</div>' +
          (nlist.length ? nlist.map(function (n) {
            return '<a class="notif-item" href="' + routineHash + '"><strong>' + esc(n.title) + '</strong><br><span class="small">' + esc(fmtDateTime(n.created_at)) + '</span></a>';
          }).join('') : '<div class="notif-item">Nada pendente.</div>') +
          '<a class="notif-item" href="' + routineHash + '"><strong>Abrir Minha Rotina →</strong></a>';
      } else {
        var f = await get('/api/crm/followups');
        var list = Array.isArray(f) ? f : (f.followups || []);
        var now = new Date();
        var late = list.filter(function (x) { return !x.done && !x.completed && x.due_at && new Date(x.due_at) < now; }).slice(0, 5);
        panel.innerHTML = '<div class="notif-head">Follow-ups em atraso</div>' +
          (late.length ? late.map(function (x) { return '<a class="notif-item" href="#/crm/agenda"><strong>' + esc(x.title || 'Follow-up') + '</strong><br><span class="small">' + esc(x.lead_name || '') + ' · ' + relTime(x.due_at) + '</span></a>'; }).join('') + '<a class="notif-item" href="#/crm/agenda"><strong>Ver agenda →</strong></a>' : '<div class="notif-item">Nada em atraso. Bom trabalho.</div>');
      }
    } catch (e) {
      panel.innerHTML = '<div class="notif-head">Notificações</div><div class="notif-item">Não foi possível carregar as notificações.</div>';
    }
  }
  function bindTopbar() {
    var toggle = $('#sidebar-toggle');
    if (toggle) toggle.addEventListener('click', function () {
      var shell = $('#shell');
      if (window.matchMedia('(max-width: 860px)').matches) {
        var open = shell.classList.toggle('mobile-open');
        shell.classList.remove('collapsed');
        $('#sidebar-backdrop').hidden = !open;
      } else {
        var collapsed = shell.classList.toggle('collapsed');
        try { localStorage.setItem('workhub_sidebar_collapsed', collapsed ? '1' : '0'); } catch (e) {}
      }
    });
    var search = $('#topbar-search');
    if (search) search.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      var q = search.value.trim();
      if (session.scope === 'owner') {
        window.__companySearch = q;
        if (location.hash === '#/owner/empresas') route(); else location.hash = '#/owner/empresas';
      } else {
        window.__leadSearchQuery = q;
        if (location.hash === '#/crm/leads') route(); else location.hash = '#/crm/leads';
      }
      search.blur();
    });
    var bell = $('#topbar-bell');
    if (bell) bell.addEventListener('click', function (e) { e.stopPropagation(); toggleNotifPanel(); });
    document.addEventListener('click', function (e) {
      var panel = $('#topbar-notif');
      if (panel && !panel.hidden && !e.target.closest('#topbar-notif') && !e.target.closest('#topbar-bell')) panel.hidden = true;
      $all('.row-menu').forEach(function (m) { m.hidden = true; });
    });
    var companyBtn = $('#topbar-company');
    if (companyBtn) companyBtn.addEventListener('click', function () {
      location.hash = session.scope === 'owner' ? '#/owner/empresas' : '#/crm/empresa';
    });
    var profileBtn = $('#topbar-profile');
    if (profileBtn) profileBtn.addEventListener('click', function () {
      location.hash = session.scope === 'owner' ? '#/owner' : '#/crm/conta';
    });
    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        var s = $('#topbar-search');
        if (s && !$('#shell').hidden) { e.preventDefault(); s.focus(); }
      }
      if (e.key === 'Escape') { var p = $('#topbar-notif'); if (p) p.hidden = true; closeSidebarMobile(); }
    });
  }

  /* ---------- Router ---------- */
  var ROUTES = {
    'owner-dashboard': renderOwnerDashboard, 'owner-companies': renderOwnerCompanies,
    'owner-finance': renderOwnerFinance, 'owner-team': renderOwnerTeam,
    'internal-overview': renderInternalOverview, 'internal-companies': renderInternalCompanies,
    'internal-projects': renderInternalProjects, 'internal-routine': renderRoutine, 'internal-finance': renderInternalFinance,
    'internal-contracts': renderInternalContracts, 'internal-reports': renderInternalReports,
    'internal-ai': renderInternalAi,
    'dashboard': renderDashboard, 'funnel': renderFunnel, 'leads': renderLeads,
    'agenda': renderAgenda, 'meta': renderMeta, 'reports': renderReports,
    'whatsapp': renderWhatsApp, 'company': renderCompany, 'projects': renderProjects,
    'account': renderAccount, 'team': renderTeamView
  };
  var ownerFinanceTab = 'entries'; // 'entries' | 'contracts'
  var metaRefreshTimer = null; // auto-refresh do relatório Meta Ads (60 s)
  var waRefreshTimer = null; // auto-refresh da lista de conversas do WhatsApp (30 s)
  var lastRoutedHash = null; // último hash realmente renderizado (evita duplo render no fallback de clique)
  function route() {
    if (!session.token) { showLogin(); return; }
    var hash = location.hash || defaultHash();
    lastRoutedHash = hash;
    // Redirecionamentos das rotas antigas do dono (sem vista própria):
    // #/owner/contratos tem item próprio no nav e só muda o separador;
    // #/owner/auditoria → Painel (secção Auditoria recente).
    if (hash === '#/owner/contratos') { ownerFinanceTab = 'contracts'; }
    if (hash === '#/owner/auditoria') { location.hash = '#/owner'; return; }
    var nav = navForScope();
    var found = null;
    nav.forEach(function (item) { if (item.hash === hash) found = item; });
    if (!found) { location.hash = defaultHash(); return; }
    if (metaRefreshTimer) { clearInterval(metaRefreshTimer); metaRefreshTimer = null; }
    if (waRefreshTimer) { clearInterval(waRefreshTimer); waRefreshTimer = null; }
    setActiveNav(found.view);
    closeSidebarMobile();
    var viewEl = $('#view');
    viewEl.innerHTML = loadingHtml();
    Promise.resolve().then(function () { return ROUTES[found.view](viewEl); }).catch(function (e) {
      viewEl.innerHTML = '<h1>Ocorreu um erro</h1><p class="error-text">' + esc(e.message) + '</p>' +
        '<p class="muted">Os dados não foram carregados. Tenta novamente.</p>' +
        '<button class="btn" onclick="location.reload()">Recarregar</button>';
    });
  }
  function closeSidebarMobile() {
    $('#shell').classList.remove('mobile-open'); $('#sidebar-backdrop').hidden = true;
  }

  /* ---------- Modal ---------- */
  function openModal(html) {
    closeModal();
    var bd = document.createElement('div');
    bd.className = 'modal-backdrop'; bd.id = 'modal-backdrop';
    bd.innerHTML = '<div class="modal" role="dialog" aria-modal="true">' + html + '</div>';
    bd.addEventListener('click', function (e) { if (e.target === bd) closeModal(); });
    document.body.appendChild(bd);
  }
  function closeModal() { var m = $('#modal-backdrop'); if (m) m.remove(); }
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });

  /* ---------- Formulários genéricos ---------- */
  function formValues(form) {
    var out = {}; var fd = new FormData(form);
    fd.forEach(function (v, k) { out[k] = typeof v === 'string' ? v.trim() : v; });
    return out;
  }
  function viewHead(title, sub, actionsHtml) {
    return '<div class="view-head"><div><p class="view-eyebrow">Worklab · ' + esc(title) + '</p><h1>' + esc(title) + '</h1><p>' + esc(sub || '') + '</p></div>' +
      (actionsHtml ? '<div class="actions">' + actionsHtml + '</div>' : '') + '</div>';
  }
  function statCard(label, value, sub) {
    return '<div class="card"><div class="stat-num">' + value + '</div><div class="stat-label">' + esc(label) + '</div>' +
      (sub ? '<div class="small muted">' + esc(sub) + '</div>' : '') + '</div>';
  }
  function stageBadge(stage) {
    return '<span class="stage s-' + esc(stage || 'novo') + '"><i></i>' + esc(STAGE_LABEL[stage] || stage || '—') + '</span>';
  }

  /* ================= OWNER ================= */
  /* ================= OWNER — Painel da Worklab (como no WorkHub do Muse) ================= */
  function statusLabel(status) {
    return { pending_approval: 'Pendente', active: 'Ativa', suspended: 'Suspensa', closed: 'Encerrada' }[status] || status || '—';
  }
  function fmtDateTimeBR(v) {
    if (!v) return '—';
    var d = new Date(v);
    return isNaN(d) ? esc(v) : d.toLocaleString('pt-BR');
  }
  async function renderOwnerDashboard(viewEl) {
    var data;
    try { data = await get('/api/owner/overview'); } catch (e) { throw e; }
    var o = data || {};
    var totalCompanies = o.total_companies != null ? o.total_companies : (o.companies != null ? o.companies : null);
    var totalLeads = o.total_leads != null ? o.total_leads : o.leads;
    var activeContracts = o.active_contracts != null ? o.active_contracts : null;
    var recurring = o.recurring_revenue_cents != null ? o.recurring_revenue_cents / 100 : null;
    var receivables = o.receivables_open_cents != null ? o.receivables_open_cents / 100 : null;
    var overdueCount = o.overdue_receivables_count != null ? o.overdue_receivables_count : null;
    var overdueValue = o.overdue_receivables_cents != null ? o.overdue_receivables_cents / 100 : null;
    var wonValue = o.won_sales_value_cents != null ? o.won_sales_value_cents / 100 : null;
    var openValue = o.open_value_cents != null ? o.open_value_cents / 100 : null;
    var companyList = o.company_list || [];
    var pending = companyList.filter(function (c) { return c.status === 'pending_approval'; });
    var recent = o.recent_activity || [];
    var html = viewHead('Sistema Worklab', 'Área só sua: todas as empresas clientes, contratos e o financeiro da Worklab.') +
      '<div class="grid grid-4">' +
      statCard('Empresas clientes', num(totalCompanies), totalLeads != null ? (totalLeads === 1 ? '1 lead em todos os CRMs' : num(totalLeads) + ' leads em todos os CRMs') : null) +
      statCard('Receita recorrente', activeContracts ? money(recurring) : '—', activeContracts != null ? activeContracts + ' contrato(s) ativo(s)' : null) +
      statCard('A receber em aberto', receivables ? money(receivables) : '—', overdueCount ? money(overdueValue) + ' em atraso' : 'sem valores atrasados') +
      statCard('Vendas ganhas nos CRMs', money(wonValue), openValue != null ? money(openValue) + ' em negociação' : null) +
      '</div>' +
      '<div class="card mt"><div class="view-head"><div><h3>Empresas cadastradas</h3></div>' +
      '<div class="actions"><button class="btn btn-gold btn-sm" id="btn-seed-demo" type="button">Criar empresas demo</button><a class="btn btn-outline btn-sm" href="#/owner/empresas">Gerir empresas ›</a></div></div>' +
      (companyList.length ? '<div class="grid grid-2">' + companyList.map(function (c) { return companyCard(c, false); }).join('') + '</div>'
        : emptyState('Ainda não há empresas cadastradas', 'Cadastre a primeira empresa cliente em Empresas.')) + '</div>';
    if (pending.length) {
      html += '<div class="card mt"><h3>Empresas aguardando aprovação</h3>' +
        pending.map(function (c) { return '<div class="list-item"><span><strong>' + esc(c.name) + '</strong><br><span class="small muted">' + esc(c.email || '') + '</span></span><a class="btn btn-sm btn-outline" href="#/owner/empresas">Aprovar em Empresas</a></div>'; }).join('') + '</div>';
    }
    html += '<div class="card mt"><h3>Auditoria recente</h3>' +
      (recent.length ? recent.slice(0, 12).map(function (a) {
        return '<div class="list-item"><span><strong>' + esc(a.action || '—') + '</strong>' +
          (a.detail ? '<br><span class="small muted">' + esc(a.detail) + '</span>' : '') + '</span>' +
          '<span class="small muted" style="text-align:right">' + esc(a.actor || '') + '<br>' + fmtDateTimeBR(a.created_at) + '</span></div>';
      }).join('') : emptyState('Ainda não há eventos registrados', 'As ações no sistema vão aparecer aqui quando forem registradas.')) + '</div>';
    html += '<div class="sep-box mt"><h3>Como funciona a separação</h3><p>Este painel é só seu — você entra com o seu PIN e vê empresas, contratos e o financeiro da Worklab. Cada cliente entra sozinho no CRM dele com o e-mail do cadastro e o código de acesso que você define em Empresas → “Acesso do cliente”, e só vê os leads e o funil dele. Você também entra no CRM de qualquer cliente pelo botão “Abrir CRM”.</p></div>';
    viewEl.innerHTML = html;
    var seedBtn = $('#btn-seed-demo');
    if (seedBtn) seedBtn.addEventListener('click', async function () {
      if (!confirm('Criar as 3 empresas demo (Horizonte Imóveis, Patas & Pelos Pet Shop e Rota Livre Viagens)? As que já existirem não são duplicadas e nada do que já existe é apagado.')) return;
      seedBtn.disabled = true;
      try {
        var r = await post('/api/owner/seed-demo', {});
        var msg = r.created && r.created.length ? 'Empresas demo criadas: ' + r.created.join(', ') + '.' : 'As 3 empresas demo já existiam — nada foi duplicado.';
        if (r.existing && r.existing.length && r.created && r.created.length) msg += ' Já existiam: ' + r.existing.join(', ') + '.';
        toast(msg); route();
      } catch (e) { showError(e.message); seedBtn.disabled = false; }
    });
    $all('[data-open-crm]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { openCompanyCrm(b.dataset.openCrm); });
    });
  }
  function metaBadgeHtml(c) {
    var label = c.meta_label || 'Meta por ligar';
    if (/pronta/i.test(label)) return '<span class="badge badge-green">Meta pronto a receber</span>';
    if (/aguardar/i.test(label)) return '<span class="badge badge-grey">Meta a aguardar serviço</span>';
    return '<span class="badge badge-grey">Meta por ligar</span>';
  }
  function accessBadgeHtml(c) {
    if (c.access_active) return '<span class="badge badge-green">Acesso ativo</span>';
    if (c.access_label && /por definir/i.test(c.access_label)) return '<span class="badge badge-grey">Acesso por definir</span>';
    return '<span class="badge badge-red">Acesso desativado</span>';
  }
  function statusBadgeHtml(status) {
    if (status === 'active') return '<span class="badge badge-green"><span class="status-dot" style="background:#43b581"></span>Ativa</span>';
    if (status === 'pending_approval') return '<span class="badge badge-gold"><span class="status-dot" style="background:#e2c78d"></span>Aguardando aprovação</span>';
    if (status === 'suspended') return '<span class="badge badge-red"><span class="status-dot" style="background:#e0655a"></span>Suspensa</span>';
    if (status === 'closed') return '<span class="badge badge-grey"><span class="status-dot" style="background:#97a3ba"></span>Encerrada</span>';
    return '<span class="badge">' + esc(statusLabel(status)) + '</span>';
  }
  function fmtDateTimeShort(v) {
    if (!v) return '—';
    var d = new Date(v);
    if (isNaN(d)) return esc(v);
    var dd = String(d.getDate()).padStart(2, '0'), mm = String(d.getMonth() + 1).padStart(2, '0');
    var hh = String(d.getHours()).padStart(2, '0'), mi = String(d.getMinutes()).padStart(2, '0');
    return dd + '/' + mm + ' às ' + hh + ':' + mi;
  }
  function companyCard(c, full) {
    var initial = String(c.name || '?').trim().charAt(0).toUpperCase();
    var reasonLine = (c.status !== 'active' && c.status_reason)
      ? '<p class="small muted">Motivo: ' + esc(c.status_reason) + (c.status_reason_at ? ' · desde ' + fmtDateTimeShort(c.status_reason_at) : '') + '</p>' : '';
    return '<div class="card company-card"><div class="company-head">' +
      '<span class="avatar">' + esc(initial) + '</span>' +
      '<div><strong>' + esc(c.name) + '</strong><br><span class="small muted">' +
      esc(c.contact_name ? c.contact_name + ' · ' : '') + esc(c.email || '') + '</span></div></div>' +
      '<p>' + metaBadgeHtml(c) + ' ' + accessBadgeHtml(c) + ' ' + statusBadgeHtml(c.status) + '</p>' + reasonLine +
      '<div class="company-stats"><span><strong>' + num(c.leads_count) + '</strong><br><span class="small muted">Leads</span></span>' +
      '<span><strong>' + money(c.open_value_cents != null ? c.open_value_cents / 100 : null) + '</strong><br><span class="small muted">Em aberto</span></span>' +
      '<span><strong>' + money(c.won_value_cents != null ? c.won_value_cents / 100 : null) + '</strong><br><span class="small muted">Ganhos</span></span></div>' +
      '<div class="company-actions"><button class="btn btn-gold btn-sm" data-open-crm="' + esc(c.id) + '">Abrir CRM →</button>' +
      (full ? '<button class="btn btn-ghost btn-sm" data-act="edit" data-id="' + esc(c.id) + '">Editar cadastro</button>' +
      '<button class="btn btn-ghost btn-sm" data-act="access" data-id="' + esc(c.id) + '">Acesso do cliente</button>' : '') + '</div></div>';
  }
  function renderKeyList(items, emptyMsg) {
    if (!items) return emptyState('Sem dados', emptyMsg);
    if (Array.isArray(items)) {
      if (!items.length) return emptyState('Sem dados', emptyMsg);
      return items.map(function (it) {
        if (typeof it === 'string') return '<div class="list-item"><span>' + esc(it) + '</span></div>';
        return '<div class="list-item"><span>' + esc(it.name || it.label || it.company || JSON.stringify(it)) + '</span><strong>' + esc(it.count != null ? it.count : (it.value != null ? it.value : '')) + '</strong></div>';
      }).join('');
    }
    var keys = Object.keys(items);
    if (!keys.length) return emptyState('Sem dados', emptyMsg);
    return keys.map(function (k) { return '<div class="list-item"><span>' + esc(k) + '</span><strong>' + esc(items[k]) + '</strong></div>'; }).join('');
  }

  async function renderOwnerCompanies(viewEl) {
    var companies = await get('/api/owner/companies');
    var list = Array.isArray(companies) ? companies : (companies.companies || []);
    var searchQ = (window.__companySearch || '').trim(); window.__companySearch = '';
    if (searchQ) {
      var ql = searchQ.toLowerCase();
      list = list.filter(function (c) { return [c.name, c.email, c.contact_name].join(' ').toLowerCase().includes(ql); });
    }
    viewEl.innerHTML = viewHead('Empresas clientes', 'Área só sua: todas as empresas clientes, contratos e o financeiro da Worklab.', '<button class="btn btn-gold" id="btn-new-company">+ Cadastrar empresa</button>') +
      (list.length
        ? '<div class="grid grid-2">' + list.map(function (c) {
          return '<div>' + companyCard(c, true) +
            '<div class="company-sub-actions"><button class="btn btn-ghost btn-sm" data-act="status" data-id="' + esc(c.id) + '" data-name="' + esc(c.name) + '">Estado da empresa</button>' +
            '<button class="btn btn-danger btn-sm" data-act="delete" data-id="' + esc(c.id) + '" data-name="' + esc(c.name) + '">Remover empresa e o CRM dela</button></div></div>';
        }).join('') + '</div>'
        : '<div class="empty"><strong>Nenhuma empresa cadastrada</strong>As empresas que cadastrares aqui são os teus clientes: cada uma tem acesso apenas ao CRM dela, com os leads, o funil e o Meta dela.<br><br><button class="btn btn-gold" id="btn-new-company-empty">Cadastrar a primeira empresa</button></div>');
    if (searchQ) {
      var headEl = viewEl.querySelector('.view-head');
      if (headEl) headEl.insertAdjacentHTML('afterend', '<p class="note">A mostrar resultados para “' + esc(searchQ) + '” — <a href="#" id="btn-clear-company-search">limpar pesquisa</a></p>');
      var clr = $('#btn-clear-company-search');
      if (clr) clr.addEventListener('click', function (e) { e.preventDefault(); route(); });
    }
    var openForm = function () { openCompanyModal(null); };
    var nb = $('#btn-new-company'); if (nb) nb.addEventListener('click', openForm);
    var nbe = $('#btn-new-company-empty'); if (nbe) nbe.addEventListener('click', openForm);
    $all('[data-open-crm]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { openCompanyCrm(b.dataset.openCrm); });
    });
    bindCompanyRows(viewEl, list);
  }
  function openCompanyModal(company) {
    var isEdit = !!company;
    var c = company || {};
    openModal('<div class="modal-head"><h2>' + (isEdit ? 'Editar empresa cliente' : 'Cadastrar empresa cliente') + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<form id="form-company-modal">' +
      '<label>Nome do responsável *<input name="contact_name" required placeholder="Ex.: Maria Silva" value="' + esc(c.contact_name || '') + '"></label>' +
      '<label>E-mail do responsável<input type="email" name="email" placeholder="nome@empresa.com.br" value="' + esc(c.email || '') + '"></label>' +
      '<label>Empresa *<input name="name" required placeholder="Ex.: Imobiliária Central" value="' + esc(c.name || '') + '"></label>' +
      '<p class="note-box">Ao cadastrar, a empresa ganha um CRM próprio e isolado: leads, funil, equipa e a integração com o Meta dela.</p>' +
      '<div class="actions"><button class="btn btn-gold" type="submit">' + (isEdit ? 'Guardar alterações' : 'Cadastrar empresa') + '</button>' +
      '<button class="btn btn-ghost" type="button" onclick="document.getElementById(\'modal-backdrop\').remove()">Cancelar</button></div></form>');
    $('#form-company-modal').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      try {
        if (isEdit) await put('/api/owner/companies/' + encodeURIComponent(c.id), { contact_name: v.contact_name, email: v.email, name: v.name });
        else await post('/api/owner/companies', { contact_name: v.contact_name, email: v.email, name: v.name });
        closeModal(); toast(isEdit ? 'Empresa atualizada.' : 'Empresa cadastrada.'); route();
      } catch (err) { showError(err.message); }
    });
  }
  async function openAccessModal(company) {
    var access = null;
    try { var r = await get('/api/owner/companies/' + encodeURIComponent(company.id) + '/access'); access = r.access || null; } catch (e) { access = null; }
    var hasAccess = !!access;
    var active = hasAccess && access.active;
    openModal('<div class="modal-head"><h2>Acesso de ' + esc(company.name) + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<p class="muted">O cliente entra no CRM da empresa com o e-mail do cadastro e o código de acesso que defines aqui — sem palavra-passe.</p>' +
      '<p>Estado do acesso: ' + (hasAccess ? (active ? '<span class="badge badge-green">Acesso ativo</span>' : '<span class="badge badge-red">Acesso desativado</span>') : '<span class="badge badge-grey">Acesso por definir</span>') + '</p>' +
      '<form id="form-access"><label>E-mail do cliente<input type="email" name="email" required value="' + esc((access && access.email) || company.email || '') + '"></label>' +
      '<label>' + (hasAccess ? 'Novo código de acesso' : 'Código de acesso') + '<input name="code" required autocomplete="off" placeholder="Ex.: cliente1234"></label>' +
      '<div class="actions"><button class="btn btn-gold" type="submit">' + (hasAccess ? 'Redefinir código' : 'Definir código') + '</button>' +
      (hasAccess ? '<button class="btn btn-ghost" type="button" id="btn-toggle-access">' + (active ? 'Desativar acesso' : 'Reativar acesso') + '</button>' : '') + '</div></form>');
    $('#form-access').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      var v = formValues(ev.target);
      try { await post('/api/owner/companies/' + encodeURIComponent(company.id) + '/access', { email: v.email, code: v.code, active: true }); closeModal(); toast('Código de acesso definido.'); route(); }
      catch (err) { showError(err.message); }
    });
    var tg = $('#btn-toggle-access');
    if (tg) tg.addEventListener('click', async function () {
      try { await post('/api/owner/companies/' + encodeURIComponent(company.id) + '/access', { email: (access && access.email) || company.email || '', active: !active }); closeModal(); toast(active ? 'Acesso desativado.' : 'Acesso reativado.'); route(); }
      catch (err) { showError(err.message); }
    });
  }
  function openStatusModal(company) {
    openModal('<div class="modal-head"><h2>Estado de ' + esc(company.name) + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<p>Estado atual: ' + statusBadgeHtml(company.status) + '</p>' +
      '<form id="form-status"><label>Novo estado<select name="status">' +
      [['pending_approval', 'Aguardando aprovação'], ['active', 'Ativa'], ['suspended', 'Suspensa'], ['closed', 'Encerrada']].map(function (s) { return '<option value="' + s[0] + '"' + (company.status === s[0] ? ' selected' : '') + '>' + esc(s[1]) + '</option>'; }).join('') + '</select></label>' +
      '<label id="status-reason-label">Motivo / nota<input name="status_reason" placeholder="Ex.: Pagamento em atraso" value="' + esc(company.status_reason || '') + '"></label>' +
      '<p class="warning-box" id="status-warning" hidden>Ao suspender ou encerrar, o cliente deixa de conseguir entrar no CRM e os leads deixam de ser recebidos.</p>' +
      '<div class="actions"><button class="btn btn-gold" type="submit">Guardar estado</button>' +
      '<button class="btn btn-ghost" type="button" onclick="document.getElementById(\'modal-backdrop\').remove()">Cancelar</button></div></form>');
    var sel = $('#form-status select[name="status"]');
    var warn = $('#status-warning');
    var reasonLabel = $('#status-reason-label');
    var sync = function () {
      var blocking = sel.value === 'suspended' || sel.value === 'closed';
      warn.hidden = !blocking;
      reasonLabel.firstChild.textContent = blocking ? 'Motivo (obrigatório)' : 'Motivo / nota';
    };
    sel.addEventListener('change', sync); sync();
    $('#form-status').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      if ((v.status === 'suspended' || v.status === 'closed') && !v.status_reason) { showError('Indica o motivo para suspender ou encerrar a empresa.'); return; }
      try {
        await put('/api/owner/companies/' + encodeURIComponent(company.id), { status: v.status, status_reason: v.status_reason || null, status_reason_at: v.status_reason ? new Date().toISOString() : null });
        closeModal(); toast('Estado da empresa atualizado.'); route();
      } catch (err) { showError(err.message); }
    });
  }
  function bindCompanyRows(viewEl, list) {
    var byId = {};
    (list || []).forEach(function (c) { byId[c.id] = c; });
    $all('[data-act]', viewEl).forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var id = btn.dataset.id, act = btn.dataset.act;
        var company = byId[id] || { id: id, name: btn.dataset.name || '' };
        if (act === 'edit') { openCompanyModal(company); return; }
        if (act === 'access') { openAccessModal(company); return; }
        if (act === 'status') { openStatusModal(company); return; }
        if (act === 'delete') {
          if (!btn.dataset.armed) {
            btn.dataset.armed = '1';
            btn.dataset.origText = btn.textContent;
            btn.textContent = 'Tocar de novo para confirmar';
            setTimeout(function () { delete btn.dataset.armed; btn.textContent = btn.dataset.origText || 'Remover empresa e o CRM dela'; }, 4000);
            return;
          }
          try { await del('/api/owner/companies/' + encodeURIComponent(id)); toast('Empresa e o CRM dela removidos.'); route(); }
          catch (e) { showError(e.message); }
        }
      });
    });
  }

  async function renderOwnerFinance(viewEl) {
    var financeRes = await get('/api/owner/finance');
    var entries = Array.isArray(financeRes) ? financeRes : (financeRes.finance || []);
    var contractsRes = await get('/api/owner/contracts');
    var contracts = Array.isArray(contractsRes) ? contractsRes : (contractsRes.contracts || []);
    var companiesRes = await get('/api/owner/companies');
    var companies = Array.isArray(companiesRes) ? companiesRes : (companiesRes.companies || []);
    var tab = ownerFinanceTab || 'entries';
    var today = new Date().toISOString().slice(0, 10);
    function entryState(e) {
      if (e.paid) return 'paid';
      if (e.date && e.date < today) return 'overdue';
      return 'pending';
    }
    function entryValue(e) { return Number(e.amount != null ? e.amount : (e.amount_cents != null ? e.amount_cents / 100 : 0)) || 0; }
    var receivables = entries.filter(function (e) { return (e.type || (e.kind === 'payable' ? 'despesa' : 'receita')) === 'receita'; });
    var payables = entries.filter(function (e) { return (e.type || (e.kind === 'payable' ? 'despesa' : 'receita')) === 'despesa'; });
    var toReceive = receivables.filter(function (e) { return !e.paid; }).reduce(function (s, e) { return s + entryValue(e); }, 0);
    var received = receivables.filter(function (e) { return e.paid; }).reduce(function (s, e) { return s + entryValue(e); }, 0);
    var overdue = receivables.filter(function (e) { return !e.paid && e.date && e.date < today; }).reduce(function (s, e) { return s + entryValue(e); }, 0);
    var toPay = payables.filter(function (e) { return !e.paid; }).reduce(function (s, e) { return s + entryValue(e); }, 0);
    var activeContracts = contracts.filter(function (c) { return c.status === 'active'; });
    var recurring = activeContracts.reduce(function (s, c) { return s + (Number(c.amount != null ? c.amount : (c.value_cents != null ? c.value_cents / 100 : 0)) || 0); }, 0);

    var html = viewHead('Financeiro', 'Contratos, mensalidades e recebimentos da Worklab.') +
      '<div class="pill-tabs" role="tablist">' +
      '<button type="button" data-ftab="entries" class="' + (tab === 'entries' ? 'active' : '') + '">Lançamentos</button>' +
      '<button type="button" data-ftab="contracts" class="' + (tab === 'contracts' ? 'active' : '') + '">Contratos</button></div>';

    if (tab === 'entries') {
      var order = { overdue: 0, pending: 1, paid: 2 };
      var sorted = entries.slice().sort(function (a, b) {
        var d = order[entryState(a)] - order[entryState(b)];
        if (d) return d;
        return String(a.date || '') < String(b.date || '') ? -1 : 1;
      });
      html += '<div class="grid grid-4">' +
        statCard('A receber', money(toReceive)) +
        statCard('Recebido', money(received)) +
        statCard('Atrasado', money(overdue)) +
        statCard('A pagar', money(toPay)) + '</div>' +
        '<div class="actions mt" style="justify-content:flex-end"><button class="btn btn-gold" id="btn-new-finance">+ Novo lançamento</button></div>' +
        '<div class="card mt">' + (sorted.length ? sorted.map(function (e) {
          var st = entryState(e);
          var isPayable = (e.type || (e.kind === 'payable' ? 'despesa' : 'receita')) === 'despesa';
          var badge = st === 'paid' ? '<span class="badge badge-green">Pago</span>' : st === 'overdue' ? '<span class="badge badge-red">Atrasado</span>' : '<span class="badge badge-gold">Pendente</span>';
          var val = entryValue(e);
          return '<div class="finance-row"><button class="check-circle' + (st === 'paid' ? ' paid' : '') + '" data-toggle-paid="' + esc(e.id) + '" data-paid="' + (st === 'paid' ? '1' : '0') + '" title="Marcar como pago/pendente" aria-label="Marcar como pago ou pendente">✓</button>' +
            '<div class="finance-main"><strong>' + esc(e.description || '—') + '</strong><br><span class="small muted">' + (isPayable ? 'A pagar' : 'A receber') + ' · vence ' + fmtDate(e.date || e.due_date) + (e.company ? ' · ' + esc(e.company) : '') + '</span></div>' +
            '<span class="finance-value' + (isPayable ? ' expense' : '') + '">' + (isPayable ? '−' : '+') + money(val) + '</span> ' + badge +
            ' <button class="btn btn-sm btn-danger" data-del-finance="' + esc(e.id) + '" title="Apagar lançamento" aria-label="Apagar lançamento">Apagar</button></div>';
        }).join('') : emptyState('Nenhum lançamento', 'Regista mensalidades a receber e contas a pagar para saberes sempre o que entra, o que sai e o que está atrasado.')) + '</div>';
    } else {
      html += '<div class="card"><div class="finance-summary"><div><p class="small muted">Receita mensal recorrente (contratos ativos)</p><div class="finance-summary-value">' + (activeContracts.length ? money(recurring) + '/mês' : '—') + '</div></div>' +
        '<div class="actions"><button class="btn btn-gold" id="btn-new-contract">+ Novo contrato</button></div></div></div>' +
        (contracts.length
          ? '<div class="grid grid-2 mt">' + contracts.map(function (c) {
            var badge = c.status === 'active' ? '<span class="badge badge-green">Ativo</span>' : c.status === 'paused' ? '<span class="badge badge-gold">Pausado</span>' : '<span class="badge badge-grey">Encerrado</span>';
            var val = Number(c.amount != null ? c.amount : (c.value_cents != null ? c.value_cents / 100 : 0)) || 0;
            var period = 'Desde ' + fmtDate(c.start_date) + (c.months ? ' · ' + c.months + ' meses' : ' · sem prazo definido');
            return '<div class="card"><div style="display:flex;justify-content:space-between;gap:10px;align-items:flex-start"><strong style="font-size:18px">' + esc(c.company || c.company_name || '—') + '</strong>' + badge + '</div>' +
              '<p class="small muted">' + esc(c.service || c.title || '—') + '</p>' +
              '<div class="contract-value">' + (val ? money(val) + '/mês' : '—') + '</div>' +
              '<p class="small muted">' + period + '</p>' +
              (c.notes ? '<p class="small clamp-2">' + esc(c.notes) + '</p>' : '') +
              '<div class="actions"><button class="btn btn-ghost btn-sm" data-edit-contract="' + esc(c.id) + '">Editar</button>' +
              '<button class="btn btn-danger btn-sm" data-del-contract="' + esc(c.id) + '">Apagar</button></div></div>';
          }).join('') + '</div>'
          : '<div class="mt">' + emptyState('Nenhum contrato registado', 'Regista os contratos dos teus clientes — valor mensal, início e duração — para acompanhares a receita recorrente.') + '</div>');
    }
    viewEl.innerHTML = html;

    $all('[data-ftab]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { ownerFinanceTab = b.dataset.ftab; route(); });
    });
    var nf = $('#btn-new-finance');
    if (nf) nf.addEventListener('click', function () { openFinanceModal(null, contracts); });
    var nc = $('#btn-new-contract');
    if (nc) nc.addEventListener('click', function () { openContractModal(null, companies); });
    $all('[data-toggle-paid]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await put('/api/owner/finance/' + encodeURIComponent(b.dataset.togglePaid), { paid: b.dataset.paid !== '1' }); toast('Lançamento atualizado.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
    $all('[data-del-finance]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!b.dataset.armed) {
          b.dataset.armed = '1'; b.textContent = 'Confirmar?';
          setTimeout(function () { delete b.dataset.armed; b.textContent = 'Apagar'; }, 4000);
          return;
        }
        try { await del('/api/owner/finance/' + encodeURIComponent(b.dataset.delFinance)); toast('Lançamento apagado.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
    $all('[data-edit-contract]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () {
        var c = contracts.find(function (x) { return String(x.id) === String(b.dataset.editContract); });
        if (c) openContractModal(c, companies);
      });
    });
    $all('[data-del-contract]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!b.dataset.armed) {
          b.dataset.armed = '1'; b.dataset.origText = b.textContent; b.textContent = 'Tocar de novo para confirmar';
          setTimeout(function () { delete b.dataset.armed; b.textContent = b.dataset.origText || 'Apagar'; }, 4000);
          return;
        }
        try { await del('/api/owner/contracts/' + encodeURIComponent(b.dataset.delContract)); toast('Contrato apagado.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
  }
  function openFinanceModal(existing, contracts) {
    var today = new Date().toISOString().slice(0, 10);
    openModal('<div class="modal-head"><h2>Novo lançamento</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<form id="form-finance-modal">' +
      '<label>Tipo<div class="pill-tabs" style="margin:8px 0 0"><button type="button" class="finance-type active" data-type="receita">A receber</button><button type="button" class="finance-type" data-type="despesa">A pagar</button></div></label>' +
      '<label>Descrição *<input name="description" required placeholder="Ex.: Mensalidade de julho — Cliente X"></label>' +
      '<label>Valor (R$) *<input name="amount" required inputmode="decimal" placeholder="0,00"></label>' +
      '<label>Vencimento *<input type="date" name="date" required value="' + today + '"></label>' +
      '<label id="finance-contract-label">Contrato (opcional)<select name="contract_id"><option value="">— Sem contrato —</option>' + (contracts || []).map(function (c) { return '<option value="' + esc(c.id) + '">' + esc((c.company || c.company_name || '') + (c.service ? ' — ' + c.service : '')) + '</option>'; }).join('') + '</select></label>' +
      '<div class="actions"><button class="btn btn-gold" type="submit">Adicionar lançamento</button>' +
      '<button class="btn btn-ghost" type="button" onclick="document.getElementById(\'modal-backdrop\').remove()">Cancelar</button></div></form>');
    var type = 'receita';
    var contractLabel = $('#finance-contract-label');
    $all('.finance-type').forEach(function (b) {
      b.addEventListener('click', function () {
        type = b.dataset.type;
        $all('.finance-type').forEach(function (x) { x.classList.toggle('active', x === b); });
        contractLabel.style.display = type === 'receita' ? '' : 'none';
      });
    });
    $('#form-finance-modal').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      var payload = { description: v.description, amount: Number(String(v.amount).replace(',', '.')), type: type, date: v.date };
      if (type === 'receita' && v.contract_id) payload.contract_id = v.contract_id;
      try { await post('/api/owner/finance', payload); closeModal(); toast('Lançamento criado.'); route(); }
      catch (err) { showError(err.message); }
    });
  }
  function openContractModal(contract, companies) {
    var isEdit = !!contract;
    var c = contract || {};
    var companyId = c.company_id || '';
    openModal('<div class="modal-head"><h2>' + (isEdit ? 'Editar contrato' : 'Novo contrato') + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<form id="form-contract-modal">' +
      '<label>Cliente *<select name="company" required><option value="">— Escolhe a empresa —</option>' + (companies || []).map(function (co) { return '<option value="' + esc(co.id) + '"' + (String(co.id) === String(companyId) ? ' selected' : '') + '>' + esc(co.name) + '</option>'; }).join('') + '</select></label>' +
      '<label>Serviço<input name="service" placeholder="Ex.: Gestão de tráfego pago" value="' + esc(c.service || c.title || '') + '"></label>' +
      '<label>Valor mensal (R$)<input name="amount" inputmode="decimal" placeholder="0,00" value="' + (c.amount != null ? esc(String(c.amount).replace('.', ',')) : '') + '"></label>' +
      '<label>Estado<select name="status"><option value="active"' + (c.status === 'active' || !c.status ? ' selected' : '') + '>Ativo</option><option value="paused"' + (c.status === 'paused' ? ' selected' : '') + '>Pausado</option><option value="closed"' + (c.status === 'closed' ? ' selected' : '') + '>Encerrado</option></select></label>' +
      '<label>Início<input type="date" name="start_date" value="' + esc(c.start_date || '') + '"></label>' +
      '<label>Duração (meses, opcional)<input name="months" inputmode="numeric" placeholder="Ex.: 3" value="' + (c.months != null ? esc(c.months) : '') + '"></label>' +
      '<label>Notas<textarea name="notes" rows="3" placeholder="Condições, renovação, observações…">' + esc(c.notes || '') + '</textarea></label>' +
      '<div class="actions"><button class="btn btn-gold" type="submit">' + (isEdit ? 'Guardar alterações' : 'Criar contrato') + '</button>' +
      '<button class="btn btn-ghost" type="button" onclick="document.getElementById(\'modal-backdrop\').remove()">Cancelar</button></div></form>');
    $('#form-contract-modal').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      var payload = {
        company: v.company, service: v.service,
        amount: v.amount ? Number(String(v.amount).replace(',', '.')) : 0,
        status: v.status, start_date: v.start_date || null,
        months: v.months ? Number(v.months) : null, notes: v.notes || null
      };
      try {
        if (isEdit) await put('/api/owner/contracts/' + encodeURIComponent(c.id), payload);
        else await post('/api/owner/contracts', payload);
        closeModal(); toast(isEdit ? 'Contrato atualizado.' : 'Contrato criado.'); route();
      } catch (err) { showError(err.message); }
    });
  }

  /* ================= CLIENT: Dashboard / Funil / Leads ================= */
  async function renderDashboard(viewEl) {
    var d = await get('/api/crm/dashboard');
    var byStage = d.counts_by_stage || d.by_stage || d.funnel || {};
    var total = d.total_leads != null ? d.total_leads : STAGES.reduce(function (s, st) { return s + (Number(byStage[st[0]] || 0) || 0); }, 0);
    var openLeads = d.open_leads != null ? d.open_leads : total - (Number(byStage.venda_realizada || 0) + Number(byStage.perdido || 0));
    var openValue = d.open_value_cents != null ? d.open_value_cents / 100 : null;
    var wonValue = d.won_value_cents != null ? d.won_value_cents / 100 : null;
    var lostValue = d.lost_value_cents != null ? d.lost_value_cents / 100 : null;
    var wonCount = d.won_leads != null ? d.won_leads : Number(byStage.venda_realizada || 0);
    var lostCount = d.lost_leads != null ? d.lost_leads : Number(byStage.perdido || 0);
    var overdue = d.followups_overdue != null ? d.followups_overdue : null;
    var dueToday = d.followups_today != null ? d.followups_today : null;
    agendaBadgeCount = overdue || 0;
    var companyName = session.company ? session.company.name : 'o teu CRM';
    var followups = d.followups_due || d.followups || [];
    var team = d.team || [];
    var months = d.finance_months || [];
    var funnel = d.funnel_by_stage || STAGES.map(function (st) { return { stage: st[0], count: Number(byStage[st[0]] || 0), pct: total ? Math.round(Number(byStage[st[0]] || 0) / total * 100) : 0, value_cents: 0 }; });
    var bySource = d.leads_by_source || [];
    var maxMonth = Math.max.apply(null, months.map(function (m) { return m.value_cents || 0; }).concat([0]));
    var donutTotal = (openValue || 0) + (wonValue || 0) + (lostValue || 0);
    function donutStyle() {
      if (!donutTotal) return 'background:var(--surface-alt)';
      var p1 = (openValue || 0) / donutTotal * 360, p2 = (wonValue || 0) / donutTotal * 360;
      return 'background:conic-gradient(#4a7fb5 0deg ' + p1 + 'deg, #2e7d4f ' + p1 + 'deg ' + (p1 + p2) + 'deg, #b3372e ' + (p1 + p2) + 'deg 360deg)';
    }
    var allLeads = await get('/api/crm/leads').catch(function () { return []; });
    var leadArr = Array.isArray(allLeads) ? allLeads : (allLeads.leads || []);
    var recent = leadArr.slice().sort(function (a, b) { return String(b.created_at || '').localeCompare(String(a.created_at || '')); }).slice(0, 5);
    var sourceColors = ['#3538CD', '#12B76A', '#B49559', '#7A5AF8', '#DC6803'];
    var maxSource = Math.max.apply(null, bySource.map(function (x) { return x.count; }).concat([1]));
    var topSource = bySource.slice().sort(function (a, b) { return b.count - a.count; })[0];
    var oldestLate = null;
    followups.forEach(function (f) {
      if (f.due_at && new Date(f.due_at) < new Date() && (!oldestLate || f.due_at < oldestLate)) oldestLate = f.due_at;
    });

    var bannerHtml = '';
    if (overdue) {
      bannerHtml = '<div class="banner" role="status"><div><strong>' + overdue + ' follow-up' + (overdue === 1 ? '' : 's') + ' atrasado' + (overdue === 1 ? '' : 's') + '.</strong>' + (oldestLate ? ' O mais antigo é de ' + relTime(oldestLate) + ' — começa por aí.' : '') + '</div><a href="#/crm/agenda">Ver agenda →</a></div>';
    }

    var html = '<p class="dash-banner">Estás no CRM de ' + esc(companyName) + ' — só os dados desta empresa aparecem aqui.</p>' +
      '<div class="view-head"><div><p class="view-eyebrow">' + esc(String(companyName).toUpperCase()) + ' · Visão geral</p><h1>Visão geral</h1><p>Os números da operação comercial, num relance.</p></div>' +
      '<div class="actions"><button class="btn btn-gold" type="button" data-qa="new-lead">+ Novo lead</button></div></div>' +
      bannerHtml +
      '<section class="kpis" aria-label="Indicadores">' +
      '<article class="card kpi"><div class="kpi-label"><span>Leads em aberto</span></div><div class="kpi-value">' + num(openLeads) + '</div><div class="kpi-sub"><b>' + num(total) + '</b> no total</div></article>' +
      '<article class="card kpi"><div class="kpi-label"><span>Valor em negociação</span></div><div class="kpi-value">' + (openValue != null ? moneyShort(openValue) : '—') + '</div><div class="kpi-sub">Soma das etapas em aberto</div></article>' +
      '<article class="card kpi"><div class="kpi-label"><span>Vendas ganhas</span></div><div class="kpi-value">' + (wonValue != null ? moneyShort(wonValue) : '—') + '</div><div class="kpi-sub"><b>' + wonCount + '</b> fechada(s)' + (d.conversion_pct != null ? ' · conversão de <b>' + d.conversion_pct + '%</b>' : '') + '</div></article>' +
      '<article class="card kpi"><div class="kpi-label"><span>Follow-ups atrasados</span></div><div class="kpi-value' + (overdue ? ' red' : '') + '">' + (overdue != null ? num(overdue) : '—') + '</div><div class="kpi-sub"><b>' + (dueToday != null ? dueToday : '—') + '</b> para hoje</div></article>' +
      '</section>' +
      '<section class="grid2">' +
      '<article class="card panel"><div class="panel-head"><div><h2>Evolução comercial</h2><p>Vendas ganhas por mês, últimos 6 meses</p></div>' + (months.length ? '<span class="panel-link">' + esc(months[months.length - 1].label || '') + '</span>' : '') + '</div>' +
      (months.length ? '<div class="chart">' + months.map(function (m) {
        var val = (m.value_cents || 0) / 100;
        var h = maxMonth ? Math.max(4, Math.round((m.value_cents || 0) / maxMonth * 118)) : 4;
        var isTop = val > 0 && (m.value_cents || 0) === maxMonth;
        return '<div class="col"><div class="bar-val' + (val ? '' : ' zero') + '">' + moneyShort(val) + '</div><div class="bar-wrap"><div class="bar' + (isTop ? ' gold' : '') + '" style="height:' + h + 'px"></div></div><div class="col-lbl">' + esc(m.label || '') + '</div></div>';
      }).join('') + '</div>' : emptyState('Sem dados de vendas por mês', 'As vendas ganhas vão aparecer aqui por mês.')) +
      '<p class="note">Meses sem vendas aparecem a zero — nenhum valor é estimado.</p>' +
      '<div class="donut-wrap"><div class="donut" style="' + donutStyle() + '"></div><div class="donut-legend">' +
      '<div><span class="dot" style="background:#4a7fb5"></span> Em negociação <strong>' + money(openValue || 0) + '</strong></div>' +
      '<div><span class="dot" style="background:#2e7d4f"></span> Ganho <strong>' + money(wonValue || 0) + '</strong></div>' +
      '<div><span class="dot" style="background:#b3372e"></span> Perdido <strong>' + money(lostValue || 0) + '</strong></div>' +
      '</div></div></article>' +
      '<article class="card panel"><div class="panel-head"><div><h2>Funil por etapa</h2><p>' + openLeads + ' em aberto · ' + wonCount + ' ganho(s) · ' + lostCount + ' perdido(s)</p></div><a class="panel-link" href="#/crm/funil">Abrir funil →</a></div>' +
      funnel.map(function (f) {
        var label = STAGE_LABEL[f.stage] || f.stage;
        var color = STAGE_COLOR[f.stage] || '#4a7fb5';
        var pct = f.pct != null ? f.pct : (total ? Math.round(f.count / total * 100) : 0);
        return '<div class="funnel-row"><div class="funnel-top"><span class="dot" style="background:' + color + '"></span><span class="funnel-name">' + esc(label) + '</span><span class="funnel-count">' + f.count + '</span><span class="funnel-pct">' + pct + '%</span><span class="funnel-val">' + money((f.value_cents || 0) / 100) + '</span></div><div class="track"><div class="fill" style="width:' + pct + '%;background:' + color + '"></div></div></div>';
      }).join('') + '</article></section>' +
      '<section class="grid2">' +
      '<article class="card panel"><div class="panel-head"><div><h2>Leads recentes</h2><p>Últimos leads de ' + esc(companyName) + '</p></div><a class="panel-link" href="#/crm/leads">Ver todos →</a></div>' +
      (recent.length ? '<div class="table-wrap" style="border:0"><table class="table"><thead><tr><th>Lead</th><th>Etapa</th><th>Origem</th><th style="text-align:right">Valor</th><th aria-label="Ações"></th></tr></thead><tbody>' +
        recent.map(function (l) {
          return '<tr><td><div class="lead-cell"><span class="avatar avatar-sm">' + esc(initials(l.name)) + '</span><strong>' + esc(l.name || 'Sem nome') + '</strong></div></td><td>' + stageBadge(l.stage) + '</td><td class="origin">' + esc(sourceLabel(l.source || l.origin)) + '</td><td class="value">' + (Number(l.value_cents) ? money(Number(l.value_cents) / 100) : '—') + '</td><td class="menu-cell"><button class="dots" type="button" data-menu-btn aria-label="Ações de ' + esc(l.name || 'lead') + '">···</button><div class="row-menu" hidden><button type="button" data-view-lead="' + esc(l.id) + '">Ver detalhe</button><button type="button" data-edit-lead="' + esc(l.id) + '">Editar</button></div></td></tr>';
        }).join('') + '</tbody></table></div>' : emptyState('Ainda não há leads', 'Os leads das campanhas de formulário vão aparecer aqui.')) + '</article>' +
      '<article class="card panel" id="followups"><div class="panel-head"><div><h2>Follow-ups</h2><p>' + (overdue != null ? overdue + ' atrasados' : '') + (dueToday != null ? ' · ' + dueToday + ' para hoje' : '') + ' — clica no círculo para concluir</p></div><a class="panel-link" href="#/crm/agenda">Ver agenda →</a></div>' +
      (followups.length ? '<div class="fu-list">' + followups.map(function (f) {
        var late = f.due_at && new Date(f.due_at) < new Date();
        return '<div class="fu"><button class="check" type="button" data-fu-done="' + esc(f.id) + '" aria-label="Concluir: ' + esc(f.title || 'Follow-up') + '"></button><div class="fu-body"><div class="fu-title">' + esc(f.title || 'Follow-up') + '</div><div class="fu-meta">' + esc(f.lead_name || '') + ' · ' + relTime(f.due_at) + '</div></div><span class="tag ' + (late ? 'tag-red' : 'tag-gold') + '">' + (late ? 'Atrasado' : 'Hoje') + '</span></div>';
      }).join('') + '</div>' : emptyState('Agenda em dia', 'Nenhum follow-up pendente.')) + '</article></section>' +
      '<section class="grid2">' +
      '<article class="card panel"><div class="panel-head"><div><h2>Leads por origem</h2><p>De onde vêm os ' + num(total) + ' leads</p></div></div>' +
      (bySource.length ? bySource.map(function (o, i) {
        return '<div class="origin-row"><span class="oname">' + esc(sourceLabel(o.source)) + '</span><div class="otrack"><div class="ofill" style="width:' + Math.round(o.count / maxSource * 100) + '%;background:' + sourceColors[i % sourceColors.length] + '"></div></div><span class="ocount">' + o.count + '</span></div>';
      }).join('') + (topSource && total ? '<p class="note"><strong style="color:var(--text)">' + Math.round(topSource.count / total * 100) + '% dos leads</strong> chegam por ' + esc(sourceLabel(topSource.source)) + ' — o canal principal de ' + esc(companyName) + '.</p>' : '') : emptyState('Sem dados de origem', 'A origem dos leads aparece aqui quando houver leads.')) + '</article>' +
      '<article class="card panel"><div class="panel-head"><div><h2>Ações rápidas</h2><p>Atalhos da operação</p></div></div>' +
      '<div class="qa-grid">' +
      '<button class="qa" type="button" data-qa="new-lead"><span class="qico">+</span> Novo lead</button>' +
      '<button class="qa" type="button" data-qa="whatsapp"><span class="qico">✆</span> Abrir WhatsApp</button>' +
      '<button class="qa" type="button" data-qa="sync-meta"><span class="qico">↻</span> Sincronizar Meta Ads</button>' +
      '<button class="qa" type="button" data-qa="agenda"><span class="qico">◷</span> Ver agenda de hoje</button>' +
      '</div>' +
      (team.length ? '<p class="note">Equipa: ' + team.map(function (m) { return '<strong style="color:var(--text)">' + esc(m.name || '') + '</strong>' + (m.role ? ' (' + esc(m.role) + ')' : ''); }).join(' · ') + '.</p>' : '') +
      '</article></section>';
    viewEl.innerHTML = html;
    refreshAgendaBadge();
    bindRowMenus(viewEl);
    bindLeadRows(viewEl);
    $all('[data-fu-done]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await post('/api/crm/followups/' + encodeURIComponent(b.dataset.fuDone) + '/done', {}); toast('Follow-up concluído.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
    $all('[data-qa]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        var qa = b.dataset.qa;
        if (qa === 'new-lead') openLeadForm(null);
        else if (qa === 'whatsapp') location.hash = '#/crm/whatsapp';
        else if (qa === 'agenda') location.hash = '#/crm/agenda';
        else if (qa === 'sync-meta') {
          b.disabled = true;
          try {
            var r = await post('/api/crm/meta/sync', {});
            var l = (r && r.leads) || {};
            toast('Sincronização concluída: ' + (l.imported || 0) + ' novo(s) lead(s).'); route();
          } catch (e) { showError(e.message); b.disabled = false; }
        }
      });
    });
  }
  async function renderAccount(viewEl) {
    var c = session.company || {};
    viewEl.innerHTML = viewHead('Minha conta', 'Os dados da tua empresa e do teu acesso ao CRM.') +
      '<div class="card"><dl class="kv"><dt>Empresa</dt><dd>' + esc(c.name || '—') + '</dd>' +
      '<dt>Responsável</dt><dd>' + esc(c.contact_name || '—') + '</dd>' +
      '<dt>E-mail de acesso</dt><dd>' + esc(c.email || '—') + '</dd>' +
      '<dt>Estado</dt><dd>' + esc(c.status || '—') + '</dd></dl>' +
      '<p class="small muted mt">Para mudar o e-mail ou o código de acesso, fala com a Worklab.</p></div>';
  }
  function leadList(list) {
    if (!list || !list.length) return emptyState('Ainda não há leads', 'Os leads das campanhas de formulário do Meta vão aparecer aqui. Também podes criar um lead manualmente na página Leads.');
    return list.map(function (l) { return '<div class="list-item"><span><strong>' + esc(l.name || 'Sem nome') + '</strong><br><span class="small muted">' + esc(l.phone || l.email || '') + '</span></span><span>' + stageBadge(l.stage) + '<br><span class="small muted">' + fmtDate(l.created_at) + '</span></span></div>'; }).join('');
  }
  function followupList(list, emptyMsg) {
    if (!list || !list.length) return emptyState('Sem follow-ups', emptyMsg || 'Não há follow-ups nesta lista.');
    return list.map(function (f) {
      var done = f.done || f.completed;
      return '<div class="list-item"><span><strong>' + esc(f.title || f.note || f.lead_name || 'Follow-up') + '</strong><br><span class="small muted">' + esc(f.lead_name || '') + ' · ' + relTime(f.due_at || f.due_date || f.date) + '</span></span>' + (f.lead_stage ? stageBadge(f.lead_stage) : '') +
        (done ? '<span class="badge badge-green">Concluído</span>' : '<button class="btn btn-sm btn-outline" data-done="' + esc(f.id) + '">Concluir</button>') + '</div>';
    }).join('');
  }

  var cachedFields = null;
  async function getCustomFields() {
    if (cachedFields) return cachedFields;
    try { var r = await get('/api/crm/custom-fields'); cachedFields = Array.isArray(r) ? r : (r.fields || r.custom_fields || []); }
    catch (e) { cachedFields = []; }
    return cachedFields;
  }
  function customFieldInputs(fields, lead) {
    lead = lead || {};
    var vals = lead.custom_fields || lead.custom || {};
    return fields.map(function (f) {
      var val = vals[f.id] != null ? vals[f.id] : (vals[f.name] != null ? vals[f.name] : (lead[f.name] || ''));
      return '<label>' + esc(f.label || f.name) + '<input name="cf_' + esc(f.id || f.name) + '" value="' + esc(val) + '" placeholder="' + esc(f.label || f.name) + '"></label>';
    }).join('');
  }
  function collectCustomFields(form, fields) {
    var out = {}; var v = formValues(form);
    fields.forEach(function (f) { var k = 'cf_' + (f.id || f.name); if (v[k] != null && v[k] !== '') out[f.id || f.name] = v[k]; });
    return out;
  }

  async function renderFunnel(viewEl) {
    var leads = await get('/api/crm/leads');
    var list = Array.isArray(leads) ? leads : (leads.leads || []);
    viewEl.innerHTML = viewHead('Funil', 'Arrasta um lead entre etapas ou usa o menu da etapa no cartão. Clica num lead para ver o detalhe.') +
      '<div class="kanban" id="kanban">' + STAGES.map(function (st) {
        var col = list.filter(function (l) { return (l.stage || 'novo') === st[0]; });
        return '<div class="kanban-col" data-stage="' + st[0] + '"><h3>' + esc(st[1]) + ' <span>' + col.length + '</span></h3>' +
          col.map(kanbanCard).join('') + '</div>';
      }).join('') + '</div>' +
      (list.length ? '' : emptyState('Ainda não há leads no funil', 'Os leads das campanhas vão aparecer aqui por etapa.'));
    bindKanban(viewEl, list);
  }
  function kanbanCard(l) {
    return '<div class="kanban-card" draggable="true" data-id="' + esc(l.id) + '" data-lead="' + esc(l.id) + '">' +
      '<div style="display:flex;gap:8px;align-items:center;margin-bottom:2px"><span class="avatar avatar-sm">' + esc(initials(l.name)) + '</span><strong style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(l.name || 'Sem nome') + '</strong></div>' +
      '<span class="small">' + esc(l.phone || l.email || '') + '</span><br>' +
      '<span class="small" style="font-weight:700;color:var(--gold-dark)">' + (Number(l.value_cents) ? money(Number(l.value_cents) / 100) : '') + '</span> ' +
      '<span class="small muted">' + esc(sourceLabel(l.source || l.origin)) + ' · ' + fmtDate(l.created_at) + '</span>' +
      '<div class="stage-move"><select data-move="' + esc(l.id) + '" aria-label="Mudar etapa">' +
      '<option value="">Mover para…</option>' + STAGES.map(function (s) { return '<option value="' + s[0] + '"' + ((l.stage || 'novo') === s[0] ? ' disabled' : '') + '>' + esc(s[1]) + '</option>'; }).join('') +
      '</select></div></div>';
  }
  function bindKanban(viewEl, list) {
    $all('.kanban-card', viewEl).forEach(function (card) {
      card.addEventListener('click', function (e) { if (e.target.tagName !== 'SELECT') openLeadDetail(card.dataset.id); });
      card.addEventListener('dragstart', function (e) { e.dataTransfer.setData('text/plain', card.dataset.id); });
    });
    $all('.kanban-col', viewEl).forEach(function (col) {
      col.addEventListener('dragover', function (e) { e.preventDefault(); col.classList.add('drag-over'); });
      col.addEventListener('dragleave', function () { col.classList.remove('drag-over'); });
      col.addEventListener('drop', async function (e) {
        e.preventDefault(); col.classList.remove('drag-over');
        var id = e.dataTransfer.getData('text/plain');
        try { await post('/api/crm/leads/' + encodeURIComponent(id) + '/stage', { stage: col.dataset.stage }); toast('Lead movido para ' + STAGE_LABEL[col.dataset.stage] + '.'); route(); }
        catch (err) { showError(err.message); }
      });
    });
    $all('[data-move]', viewEl).forEach(function (sel) {
      sel.addEventListener('change', async function () {
        if (!sel.value) return;
        try { await post('/api/crm/leads/' + encodeURIComponent(sel.dataset.move) + '/stage', { stage: sel.value }); toast('Lead movido.'); route(); }
        catch (err) { showError(err.message); sel.value = ''; }
      });
    });
  }
  async function openLeadDetail(id) {
    var leads = await get('/api/crm/leads');
    var list = Array.isArray(leads) ? leads : (leads.leads || []);
    var l = list.find(function (x) { return String(x.id) === String(id); });
    if (!l) { showError('Lead não encontrado.'); return; }
    var fields = await getCustomFields();
    var vals = l.custom_fields || l.custom || {};
    var cfHtml = fields.length ? '<h3>Campos personalizados</h3><dl class="kv">' + fields.map(function (f) {
      var v = vals[f.id] != null ? vals[f.id] : (vals[f.name] != null ? vals[f.name] : (l[f.name] || '—'));
      return '<dt>' + esc(f.label || f.name) + '</dt><dd>' + esc(v) + '</dd>';
    }).join('') + '</dl>' : '';
    openModal('<div class="modal-head"><h2>' + esc(l.name || 'Sem nome') + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
      '<p>' + stageBadge(l.stage) + '</p><dl class="kv">' +
      '<dt>Telefone</dt><dd>' + esc(l.phone || '—') + '</dd><dt>E-mail</dt><dd>' + esc(l.email || '—') + '</dd>' +
      '<dt>Origem</dt><dd>' + esc(sourceLabel(l.source || l.origin)) + '</dd><dt>Valor</dt><dd>' + (Number(l.value_cents) ? money(Number(l.value_cents) / 100) : '—') + '</dd><dt>Responsável</dt><dd>' + esc(l.assigned_to || '—') + '</dd><dt>Campanha</dt><dd>' + esc(l.campaign || '—') + '</dd>' +
      '<dt>Criado em</dt><dd>' + fmtDateTime(l.created_at) + '</dd><dt>Notas</dt><dd>' + esc(l.notes || '—') + '</dd></dl>' + cfHtml +
      '<div class="actions mt"><button class="btn btn-outline" id="m-edit">Editar</button>' +
      (l.phone ? '<a class="btn btn-gold" target="_blank" rel="noopener" href="https://wa.me/' + phoneDigits(l.phone) + '">Enviar pelo WhatsApp</a>' : '') +
      '</div>');
    $('#m-edit').addEventListener('click', function () { closeModal(); openLeadForm(l); });
  }
  function openLeadForm(lead) {
    get('/api/crm/team').then(function (r) { window.__team = Array.isArray(r) ? r : (r.team || []); }).catch(function () { window.__team = []; });
    getCustomFields().then(function (fields) {
      lead = lead || {};
      openModal('<div class="modal-head"><h2>' + (lead.id ? 'Editar lead' : 'Novo lead') + '</h2><button class="btn btn-ghost btn-sm" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>' +
        '<form id="form-lead"><label>Nome<input name="name" required value="' + esc(lead.name || '') + '"></label>' +
        '<div class="form-row"><label>Telefone<input name="phone" value="' + esc(lead.phone || '') + '"></label>' +
        '<label>E-mail<input type="email" name="email" value="' + esc(lead.email || '') + '"></label></div>' +
        '<div class="form-row"><label>Etapa<select name="stage">' + STAGES.map(function (s) { return '<option value="' + s[0] + '"' + ((lead.stage || 'novo') === s[0] ? ' selected' : '') + '>' + esc(s[1]) + '</option>'; }).join('') + '</select></label>' +
        '<label>Origem<select name="source">' + ['meta_ads', 'whatsapp', 'indicacao', 'manual'].map(function (o) { return '<option value="' + o + '"' + ((lead.source || 'manual') === o ? ' selected' : '') + '>' + esc(sourceLabel(o)) + '</option>'; }).join('') + '</select></label></div>' +
        '<div class="form-row"><label>Valor (R$)<input name="value" type="number" min="0" step="0.01" value="' + esc(lead.value != null ? lead.value : (lead.value_cents != null ? (lead.value_cents / 100) : '')) + '" placeholder="Ex.: 420000"></label>' +
        '<label>Responsável (equipa)<select name="assigned_to"><option value="">— Sem responsável —</option>' + (window.__team || []).map(function (m) { return '<option value="' + esc(m.name) + '"' + ((lead.assigned_to || '') === m.name ? ' selected' : '') + '>' + esc(m.name) + '</option>'; }).join('') + '</select></label></div>' +
        '<label>Notas<textarea name="notes" rows="3">' + esc(lead.notes || '') + '</textarea></label>' +
        (fields.length ? '<h3>Campos personalizados</h3>' + customFieldInputs(fields, lead) : '') +
        '<button class="btn btn-gold" type="submit">' + (lead.id ? 'Guardar alterações' : 'Criar lead') + '</button></form>');
      $('#form-lead').addEventListener('submit', async function (e) {
        e.preventDefault(); var v = formValues(e.target); v.custom_fields = collectCustomFields(e.target, fields);
        if (v.value !== '' && v.value != null) v.value = Number(String(v.value).replace(',', '.')); else delete v.value;
        try {
          if (lead.id) await put('/api/crm/leads/' + encodeURIComponent(lead.id), v);
          else await post('/api/crm/leads', v);
          closeModal(); toast(lead.id ? 'Lead atualizado.' : 'Lead criado.'); route();
        } catch (err) { showError(err.message); }
      });
    });
  }

  async function renderLeads(viewEl) {
    var leads = await get('/api/crm/leads');
    var list = Array.isArray(leads) ? leads : (leads.leads || []);
    var fields = await getCustomFields();
    var presetQ = window.__leadSearchQuery || ''; window.__leadSearchQuery = '';
    var allLeadsList = list;
    if (presetQ) {
      var pq = presetQ.toLowerCase();
      list = list.filter(function (l) { return [l.name, l.phone, l.email].join(' ').toLowerCase().includes(pq); });
    }
    viewEl.innerHTML = viewHead('Leads', 'Todos os leads da empresa, com pesquisa e campos personalizados.', '<button class="btn btn-gold" id="btn-new-lead">Novo lead</button>') +
      '<div class="card"><label style="margin-bottom:0">Pesquisar<input id="lead-search" value="' + esc(presetQ) + '" placeholder="Pesquisa por nome, telefone ou e-mail…"></label></div>' +
      '<div class="mt" id="leads-table">' + leadsTable(list, fields) + '</div>';
    $('#btn-new-lead').addEventListener('click', function () { openLeadForm(null); });
    $('#lead-search').addEventListener('input', function (e) {
      var q = e.target.value.toLowerCase();
      var filtered = allLeadsList.filter(function (l) { return [l.name, l.phone, l.email].join(' ').toLowerCase().includes(q); });
      $('#leads-table').innerHTML = leadsTable(filtered, fields);
      bindLeadRows(viewEl);
      bindRowMenus(viewEl);
    });
    bindLeadRows(viewEl);
    bindRowMenus(viewEl);
  }
  function leadsTable(list, fields) {
    if (!list.length) return emptyState('Ainda não há leads', 'Os leads das campanhas de formulário vão aparecer aqui. Cria um lead manualmente com o botão “Novo lead”.');
    return '<div class="table-wrap"><table><thead><tr><th>Nome</th><th>Contacto</th><th>Etapa</th><th>Origem</th><th>Valor</th>' +
      (fields || []).map(function (f) { return '<th>' + esc(f.label || f.name) + '</th>'; }).join('') +
      '<th>Criado em</th><th>Ações</th></tr></thead><tbody>' +
      list.map(function (l) {
        var vals = l.custom_fields || l.custom || {};
        return '<tr><td><div class="lead-cell"><span class="avatar avatar-sm">' + esc(initials(l.name)) + '</span><strong>' + esc(l.name || 'Sem nome') + '</strong></div></td><td>' + esc(l.phone || '—') + '<br><span class="small muted">' + esc(l.email || '') + '</span></td>' +
          '<td>' + stageBadge(l.stage) + '</td><td>' + esc(sourceLabel(l.source || l.origin)) + '</td><td><strong>' + (Number(l.value_cents) ? money(Number(l.value_cents) / 100) : '—') + '</strong></td>' +
          (fields || []).map(function (f) { var v = vals[f.id] != null ? vals[f.id] : (vals[f.name] != null ? vals[f.name] : (l[f.name] || '—')); return '<td>' + esc(v) + '</td>'; }).join('') +
          '<td>' + fmtDate(l.created_at) + '</td><td class="menu-cell"><button class="dots" type="button" data-menu-btn aria-label="Ações de ' + esc(l.name || 'lead') + '">···</button>' +
          '<div class="row-menu" hidden><button type="button" data-view-lead="' + esc(l.id) + '">Ver detalhe</button>' +
          '<button type="button" data-edit-lead="' + esc(l.id) + '">Editar</button>' +
          '<button type="button" class="danger" data-del-lead="' + esc(l.id) + '">Eliminar</button></div></td></tr>';
      }).join('') + '</tbody></table></div>';
  }
  function bindLeadRows(viewEl) {
    $all('[data-view-lead]', viewEl).forEach(function (b) { b.addEventListener('click', function () { openLeadDetail(b.dataset.viewLead); }); });
    $all('[data-edit-lead]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        var leads = await get('/api/crm/leads'); var list = Array.isArray(leads) ? leads : (leads.leads || []);
        var l = list.find(function (x) { return String(x.id) === String(b.dataset.editLead); });
        if (l) openLeadForm(l);
      });
    });
    $all('[data-del-lead]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Eliminar este lead? Esta ação não pode ser desfeita.')) return;
        try { await del('/api/crm/leads/' + encodeURIComponent(b.dataset.delLead)); toast('Lead eliminado.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
  }

  /* ---------- Agenda (follow-ups) ---------- */
  async function renderAgenda(viewEl) {
    var items = await get('/api/crm/followups');
    var list = Array.isArray(items) ? items : (items.followups || []);
    var today = new Date(); today.setHours(0, 0, 0, 0);
    function dayOf(v) { var d = new Date(v); d.setHours(0, 0, 0, 0); return d; }
    function dueOf(f) { return f.due_at || f.due_date; }
    var overdue = list.filter(function (f) { return !f.done && !f.completed && dueOf(f) && dayOf(dueOf(f)) < today; });
    var todayL = list.filter(function (f) { return !f.done && !f.completed && dueOf(f) && dayOf(dueOf(f)).getTime() === today.getTime(); });
    var tomorrow = new Date(today); tomorrow.setDate(tomorrow.getDate() + 1);
    var tomorrowL = list.filter(function (f) { return !f.done && !f.completed && dueOf(f) && dayOf(dueOf(f)).getTime() === tomorrow.getTime(); });
    var done = list.filter(function (f) { return f.done || f.completed; });
    var leads = await get('/api/crm/leads').catch(function () { return []; });
    var leadListArr = Array.isArray(leads) ? leads : (leads.leads || []);
    // Viagens agendadas (Rota Livre): leads com data da viagem, ordenadas por data.
    var trips = leadListArr.filter(function (l) { return l.custom_fields && l.custom_fields.travel_date; })
      .sort(function (a, b) { return String(a.custom_fields.travel_date).localeCompare(String(b.custom_fields.travel_date)); });
    var tripsHtml = trips.length ? '<div class="card mt"><h3>Viagens agendadas (' + trips.length + ')</h3>' +
      trips.map(function (l) {
        return '<div class="list-item"><span><strong>' + esc(l.custom_fields.destination || 'Destino a definir') + '</strong> · ' + esc(l.name || 'Sem nome') +
          '<br><span class="small muted">' + fmtDate(l.custom_fields.travel_date) + (l.custom_fields.travelers ? ' · ' + esc(l.custom_fields.travelers) + ' viajante(s)' : '') + '</span></span>' +
          '<span>' + stageBadge(l.stage) + '</span></div>';
      }).join('') + '</div>' : '';
    viewEl.innerHTML = viewHead('Agenda', 'Follow-ups: em atraso, hoje, amanhã e concluídos.') +
      '<div class="card"><h3>Novo follow-up</h3><form id="form-followup" class="form-row-3">' +
      '<label>Lead<select name="lead_id"><option value="">— Sem lead associado —</option>' + leadListArr.map(function (l) { return '<option value="' + esc(l.id) + '">' + esc(l.name || 'Sem nome') + '</option>'; }).join('') + '</select></label>' +
      '<label>Data<input type="date" name="due_date" required></label>' +
      '<label>Título / nota<input name="title" required placeholder="Ex.: Ligar para confirmar visita"></label>' +
      '<div><button class="btn btn-gold" type="submit">Criar follow-up</button></div></form></div>' +
      tripsHtml +
      '<div class="grid grid-2 mt">' +
      '<div class="card"><h3>Em atraso (' + overdue.length + ')</h3>' + followupList(overdue, 'Nada em atraso.') + '</div>' +
      '<div class="card"><h3>Hoje (' + todayL.length + ')</h3>' + followupList(todayL, 'Nada para hoje.') + '</div>' +
      '<div class="card"><h3>Amanhã (' + tomorrowL.length + ')</h3>' + followupList(tomorrowL, 'Nada para amanhã.') + '</div>' +
      '<div class="card"><h3>Concluídos (' + done.length + ')</h3>' + followupList(done, 'Ainda não há follow-ups concluídos.') + '</div></div>';
    $('#form-followup').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      try { await post('/api/crm/followups', { lead_id: v.lead_id || null, title: v.title, due_at: v.due_date ? new Date(v.due_date + 'T12:00:00').toISOString() : null }); toast('Follow-up criado.'); route(); } catch (err) { showError(err.message); }
    });
    $all('[data-done]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await post('/api/crm/followups/' + encodeURIComponent(b.dataset.done) + '/done', {}); toast('Follow-up concluído.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
  }

  /* ---------- Meta Ads ---------- */
  // Ligação OAuth com o Facebook + relatório da campanha.
  // Fluxo: "Conectar com o Facebook" -> login/aprovações no Facebook ->
  // "Conectado" -> escolher conta de anúncios + campanha + Página +
  // formulário (por esta ordem) -> relatório só dessa campanha (leads,
  // alcance, impressões, gasto, cliques, CTR, custo por lead) com
  // atualização automática a cada 60 s. Só OAuth — não há ligação manual.
  function metaInsightsHtml(ins) {
    if (!ins) return emptyState('Ainda não há dados da campanha', 'Liga o Facebook acima e escolhe a conta, a campanha e o formulário.');
    var a = ins.account || {};
    function kpi(label, value, sub) {
      return '<div class="card kpi-card"><div class="stat-num">' + value + '</div><div class="stat-label">' + esc(label) + '</div>' + (sub ? '<div class="small muted">' + esc(sub) + '</div>' : '') + '</div>';
    }
    var camps = ins.campaigns || [];
    var src = ins.source === 'meta' ? 'Dados do Meta (ao vivo)' : 'Dados guardados da última sincronização';
    return '<p class="small muted">Fonte: ' + esc(src) + ' · Atualizado às ' + fmtDateTime(ins.fetched_at) +
      (ins.selected_campaign ? '<br>Campanha: <strong>' + esc(ins.selected_campaign.name || ins.selected_campaign.id) + '</strong>' : '') +
      (ins.live === false && ins.source === 'meta' ? ' · em cache (atualiza de 60 em 60 s)' : '') +
      '<br>O Meta atrasa os dados de anúncios alguns minutos; os leads do formulário chegam em tempo real pelo webhook.</p>' +
      '<div class="grid grid-4">' +
      kpi('Leads gerados', num(a.leads), 'últimos 30 dias') +
      kpi('Alcance', num(a.reach), 'pessoas alcançadas') +
      kpi('Impressões', num(a.impressions), 'vezes exibido') +
      kpi('Gasto', a.spend != null ? money(a.spend) : '—', 'últimos 30 dias') + '</div>' +
      '<div class="grid grid-4 mt">' +
      kpi('Cliques', num(a.clicks), a.ctr != null ? ('CTR ' + Number(a.ctr).toLocaleString('pt-BR') + '%') : 'CTR —') +
      kpi('CTR', a.ctr != null ? (Number(a.ctr).toLocaleString('pt-BR') + '%') : '—', 'cliques / impressões') +
      kpi('CPM', a.cpm != null ? money(a.cpm) : '—', 'custo por 1 000 impressões') +
      kpi('Custo por lead', a.cost_per_lead != null ? money(a.cost_per_lead) : '—', 'gasto / leads') + '</div>' +
      '<div class="card mt"><h3>' + (ins.selected_campaign ? 'Campanha escolhida' : 'Campanhas') + '</h3>' +
      (camps.length ? '<div class="table-wrap"><table><thead><tr><th>Campanha</th><th>Gasto</th><th>Alcance</th><th>Impressões</th><th>Cliques</th><th>Leads</th><th>Custo/lead</th></tr></thead><tbody>' +
        camps.map(function (c) {
          return '<tr><td><strong>' + esc(c.name || 'Sem nome') + '</strong>' + (c.status ? '<br><span class="small muted">' + esc(campaignStatusLabel(c.status)) + '</span>' : '') + '</td><td>' + money(c.spend || 0) + '</td><td>' + num(c.reach) + '</td><td>' + num(c.impressions) + '</td><td>' + num(c.clicks) + '</td><td>' + num(c.leads) + '</td><td>' + (c.cost_per_lead != null ? money(c.cost_per_lead) : '—') + '</td></tr>';
        }).join('') + '</tbody></table></div>'
        : emptyState('Ainda não há campanhas com dados', 'Liga o Facebook e escolhe a conta de anúncios e a campanha.')) + '</div>';
  }
  function campaignStatusLabel(s) {
    var v = String(s || '').toUpperCase();
    if (v === 'ACTIVE') return 'Ativa';
    if (v === 'PAUSED') return 'Pausada';
    if (v === 'DELETED') return 'Eliminada';
    if (v === 'ARCHIVED') return 'Arquivada';
    if (v === 'PENDING_REVIEW' || v === 'IN_PROCESS') return 'Em revisão';
    if (v === 'DISAPPROVED') return 'Reprovada';
    if (v === 'WITH_ISSUES') return 'Com problemas';
    return s || '';
  }
  async function loadMetaInsights(box) {
    box.innerHTML = loadingHtml('A carregar o relatório…');
    try {
      var r = await get('/api/crm/meta/insights');
      box.innerHTML = metaInsightsHtml(r);
    } catch (e) {
      box.innerHTML = '<p class="error-text">' + esc(e.message) + '</p>';
    }
  }
  async function renderMeta(viewEl) {
    var metaRes = await get('/api/crm/meta').catch(function (e) { return null; });
    var oauth = (metaRes && metaRes.oauth) || {};
    var m = (metaRes && (metaRes.meta || metaRes)) || {};
    var syncLog = await get('/api/crm/meta/sync-log').catch(function () { return []; });
    // O servidor devolve { ok: true, sync_log: [...] }: sem ler sync_log
    // o registo ficava sempre vazio ("Ainda não há sincronizações
    // registadas"), mesmo depois de sincronizações manuais.
    var logList = Array.isArray(syncLog) ? syncLog : (syncLog.sync_log || syncLog.log || syncLog.entries || []);
    // Resultado do callback OAuth: #/crm/meta?meta=connected
    var hashQuery = (location.hash.split('?')[1] || '');
    var metaResult = new URLSearchParams(hashQuery).get('meta');
    var resultNote = '';
    if (metaResult === 'connected') resultNote = '<p class="ok-text">Facebook ligado com sucesso. Agora escolhe a conta de anúncios, a campanha e o formulário abaixo.</p>';
    else if (metaResult === 'denied') resultNote = '<p class="error-text">A ligação ao Facebook foi cancelada. Podes tentar outra vez.</p>';
    else if (metaResult === 'expired') resultNote = '<p class="error-text">A ligação expirou antes de terminar. Clica outra vez em "Conectar com o Facebook".</p>';
    else if (metaResult === 'error') resultNote = '<p class="error-text">Não foi possível ligar ao Facebook. Verifica a app do Meta e tenta outra vez.</p>';
    var connectHtml;
    if (!oauth.configured) {
      connectHtml = '<p class="error-text">A app do Meta ainda não está configurada pela Worklab. Fala com a Worklab.</p>';
    } else if (oauth.connected) {
      connectHtml = '<p><span class="badge badge-green">Conectado</span> ' + (oauth.facebook_user_name ? esc(oauth.facebook_user_name) : 'Facebook ligado') + '</p>' +
        '<p class="small muted">Token válido até: ' + fmtDateTime(oauth.token_expires_at) + ' (renova-se sozinho)</p>' +
        '<button class="btn btn-outline" id="btn-meta-disconnect" type="button">Desligar o Facebook</button>';
    } else {
      connectHtml = '<p class="small muted">Faz login com o Facebook da empresa e aprova as permissões (Páginas, anúncios e leads). O WorkHub nunca vê nem guarda a tua senha do Facebook.</p>' +
        '<button class="btn btn-facebook" id="btn-meta-connect" type="button">Conectar com o Facebook</button>';
    }
    var selectHtml = '';
    if (oauth.connected) {
      selectHtml = '<div class="card mt"><h3>Escolher conta, campanha, Página e formulário</h3>' +
        '<p class="small muted">Escolhe por esta ordem: conta de anúncios, campanha, Página e formulário. O relatório e os leads passam a ser só dessa campanha — as outras campanhas que usam o mesmo formulário ficam de fora.</p>' +
        '<form id="form-meta-select">' +
        '<label>Conta de anúncios<select name="ad_account_id" id="sel-ad-account"><option value="">A carregar…</option></select></label>' +
        '<label>Campanha<select name="campaign_id" id="sel-campaign"><option value="">Escolhe primeiro a conta de anúncios</option></select></label>' +
        '<label>Página<select name="page_id" id="sel-page"><option value="">A carregar…</option></select></label>' +
        '<label>Formulário<select name="form_id" id="sel-form"><option value="">Escolhe primeiro a Página</option></select></label>' +
        '<button class="btn btn-gold" type="submit">Guardar seleção</button> <span id="select-status" class="small muted"></span></form></div>';
    }
    viewEl.innerHTML = viewHead('Meta Ads', 'Liga o Facebook, escolhe a conta, a campanha e o formulário, e acompanha a campanha.') + resultNote +
      '<div class="grid grid-2"><div class="card"><h3>Conectar com o Facebook</h3>' + connectHtml +
      '<p class="small muted mt">Estado: ' + (m.status ? '<span class="badge badge-green">' + esc(m.status) + '</span>' : '<span class="badge badge-grey">Sem ligação registada</span>') + '</p>' +
      '<p class="small muted">Última sincronização: ' + fmtDateTime(m.last_sync || m.last_sync_at) + '</p></div>' +
      '<div class="card"><h3>Relatório da campanha</h3>' +
      '<p class="small muted">Atualiza sozinho a cada 60 segundos enquanto estiveres nesta página.</p>' +
      '<button class="btn btn-gold" id="btn-meta-refresh" type="button">Atualizar agora</button> ' +
      '<button class="btn btn-outline" id="btn-meta-sync" type="button">Sincronizar leads</button> ' +
      '<button class="btn btn-outline" id="btn-meta-diagnose" type="button">Testar ligação</button>' +
      '<p id="sync-status" class="small muted"></p><div id="diagnose-result" class="mt"></div></div></div>' +
      selectHtml +
      '<div id="meta-insights" class="mt">' + loadingHtml('A carregar o relatório…') + '</div>' +
      '<div class="card mt"><h3>Importar leads por CSV</h3><p class="small muted">Escolhe um ficheiro CSV exportado do Meta. O ficheiro é lido no navegador e as linhas são enviadas para o servidor. Colunas esperadas: nome, telefone, e-mail (e outras colunas do formulário).</p>' +
      '<label> Ficheiro CSV<input type="file" id="csv-file" accept=".csv,text/csv"></label>' +
      '<button class="btn" id="btn-import-csv" type="button">Importar CSV</button><p id="csv-status" class="small muted"></p></div>' +
      '<div class="card mt" id="meta-sync-log"><h3>Registo de sincronizações</h3>' +
      (logList.length ? '<div class="table-wrap"><table><thead><tr><th>Data</th><th>Tipo</th><th>Recebidos</th><th>Importados</th><th>Duplicados</th><th>Inválidos</th><th>Nota</th></tr></thead><tbody>' +
        logList.map(function (s) { return '<tr><td>' + fmtDateTime(s.created_at || s.date) + '</td><td>' + esc(s.kind || '—') + '</td><td>' + esc(s.received != null ? s.received : '—') + '</td><td>' + esc(s.imported != null ? s.imported : '—') + '</td><td>' + esc(s.duplicates != null ? s.duplicates : '—') + '</td><td>' + esc(s.invalid != null ? s.invalid : '—') + '</td><td class="small">' + esc(s.note || '') + '</td></tr>'; }).join('') + '</tbody></table></div>'
        : emptyState('Ainda não há sincronizações registadas', 'O registo aparece aqui quando houver uma sincronização.')) + '</div>';
    var insightsBox = $('#meta-insights');
    loadMetaInsights(insightsBox);
    metaRefreshTimer = setInterval(function () { loadMetaInsights(insightsBox); }, 60000);
    var btnConnect = $('#btn-meta-connect');
    if (btnConnect) btnConnect.addEventListener('click', async function () {
      btnConnect.disabled = true; btnConnect.textContent = 'A abrir o Facebook…';
      try {
        var r = await post('/api/crm/meta/oauth/start', {});
        if (r && r.url) window.location.href = r.url;
      } catch (e) { showError(e.message); btnConnect.disabled = false; btnConnect.textContent = 'Conectar com o Facebook'; }
    });
    var btnDisconnect = $('#btn-meta-disconnect');
    if (btnDisconnect) btnDisconnect.addEventListener('click', async function () {
      if (!window.confirm('Desligar o Facebook? Os dados guardados ficam, mas o relatório deixa de atualizar.')) return;
      try { await post('/api/crm/meta/oauth/disconnect', {}); toast('Facebook desligado.'); route(); } catch (e) { showError(e.message); }
    });
    $('#btn-meta-refresh').addEventListener('click', function () { loadMetaInsights(insightsBox); });
    $('#btn-meta-sync').addEventListener('click', async function () {
      var st = $('#sync-status'); st.textContent = 'A sincronizar leads…';
      try {
        var r = await post('/api/crm/meta/sync', {});
        var l = (r && r.leads) || {};
        // Mostrar também recebidos/inválidos/outra campanha — sem isso, um
        // "0 novos, 0 duplicados" não dizia se o Meta não devolveu leads,
        // se foram todos de outra campanha ou se os campos não foram lidos.
        st.textContent = 'Sincronizado: ' + (l.received != null ? l.received : '—') + ' recebido(s) do Meta · ' + (l.imported || 0) + ' novo(s) · ' + (l.duplicates || 0) + ' duplicado(s)' +
          (l.invalid ? ' · ' + l.invalid + ' inválido(s) (sem nome/telefone/email reconhecíveis)' : '') +
          (l.skipped_other_campaign ? ' · ' + l.skipped_other_campaign + ' de outra campanha' : '');
        if (l.error) { showError(l.error); } else { toast('Sincronização concluída.'); }
        loadMetaInsights(insightsBox);
        reloadSyncLog();
      } catch (e) { st.textContent = ''; showError(e.message); }
    });
    // Recarrega só o Registo de sincronizações, para a linha da
    // sincronização aparecer sem recarregar a página toda.
    async function reloadSyncLog() {
      var card = $('#meta-sync-log'); if (!card) return;
      try {
        var sl = await get('/api/crm/meta/sync-log');
        var list = Array.isArray(sl) ? sl : (sl.sync_log || sl.log || sl.entries || []);
        card.innerHTML = '<h3>Registo de sincronizações</h3>' +
          (list.length ? '<div class="table-wrap"><table><thead><tr><th>Data</th><th>Tipo</th><th>Recebidos</th><th>Importados</th><th>Duplicados</th><th>Inválidos</th><th>Nota</th></tr></thead><tbody>' +
            list.map(function (s) { return '<tr><td>' + fmtDateTime(s.created_at || s.date) + '</td><td>' + esc(s.kind || '—') + '</td><td>' + esc(s.received != null ? s.received : '—') + '</td><td>' + esc(s.imported != null ? s.imported : '—') + '</td><td>' + esc(s.duplicates != null ? s.duplicates : '—') + '</td><td>' + esc(s.invalid != null ? s.invalid : '—') + '</td><td class="small">' + esc(s.note || '') + '</td></tr>'; }).join('') + '</tbody></table></div>'
            : emptyState('Ainda não há sincronizações registadas', 'O registo aparece aqui quando houver uma sincronização.'));
      } catch (e) { /* o registo fica como estava */ }
    }
    // "Testar ligação": verifica token, token da Página, subscrição da
    // Página ao webhook e leitura dos leads do formulário, passo a passo.
    var btnDiagnose = $('#btn-meta-diagnose');
    if (btnDiagnose) btnDiagnose.addEventListener('click', async function () {
      var box = $('#diagnose-result'); if (!box) return;
      box.innerHTML = loadingHtml('A testar a ligação…');
      try {
        var d = await get('/api/crm/meta/oauth/diagnose');
        var steps = d.steps || [];
        box.innerHTML = steps.length
          ? '<div class="table-wrap"><table><tbody>' + steps.map(function (s) {
              return '<tr><td><span class="' + (s.ok ? 'diag-ok' : 'diag-bad') + '">' + (s.ok ? '✓' : '✕') + '</span></td><td><strong>' + esc(s.label) + '</strong><br><span class="small muted">' + esc(s.detail || '') + '</span></td></tr>';
            }).join('') + '</tbody></table></div>' +
            '<p class="small muted">Leads de teste da ferramenta do Meta nem sempre chegam pelo webhook nem aparecem na lista do formulário — o teste definitivo é um lead real de anúncio.</p>'
          : '<p class="small muted">Sem resultado do diagnóstico.</p>';
      } catch (e) { box.innerHTML = '<p class="error-text">' + esc(e.message) + '</p>'; }
    });
    // Escolha de conta / campanha / Página / formulário (só quando ligado),
    // por esta ordem. A campanha é carregada da conta escolhida.
    var selAccount = $('#sel-ad-account'), selCampaign = $('#sel-campaign'), selPage = $('#sel-page'), selForm = $('#sel-form');
    if (selAccount) {
      (async function () {
        try {
          var acc = await get('/api/crm/meta/oauth/accounts');
          var accounts = acc.ad_accounts || [], pages = acc.pages || [];
          selAccount.innerHTML = '<option value="">Escolhe a conta de anúncios</option>' + accounts.map(function (a) { return '<option value="' + esc(a.id) + '"' + (m.ad_account_id === a.id || ('act_' + m.ad_account_id) === a.id ? ' selected' : '') + '>' + esc(a.name || a.id) + ' (' + esc(a.id) + ')</option>'; }).join('');
          selPage.innerHTML = '<option value="">Escolhe a Página</option>' + pages.map(function (p) { return '<option value="' + esc(p.id) + '"' + (m.page_id === p.id ? ' selected' : '') + '>' + esc(p.name || p.id) + '</option>'; }).join('');
          if (selAccount.value) await loadCampaigns(selAccount.value);
          if (m.page_id) loadForms(m.page_id);
        } catch (e) {
          selAccount.innerHTML = '<option value="">Não foi possível carregar</option>';
          selPage.innerHTML = '<option value="">Não foi possível carregar</option>';
          showError(e.message);
        }
      })();
      selAccount.addEventListener('change', function () {
        selCampaign.innerHTML = '<option value="">Escolhe primeiro a conta de anúncios</option>';
        if (selAccount.value) loadCampaigns(selAccount.value);
      });
      selPage.addEventListener('change', function () { if (selPage.value) loadForms(selPage.value); });
      async function loadCampaigns(accountId) {
        selCampaign.innerHTML = '<option value="">A carregar campanhas…</option>';
        try {
          var c = await get('/api/crm/meta/oauth/campaigns?ad_account_id=' + encodeURIComponent(accountId));
          var camps = c.campaigns || [];
          selCampaign.innerHTML = camps.length
            ? '<option value="">Escolhe a campanha</option>' + camps.map(function (cp) { return '<option value="' + esc(cp.id) + '"' + (m.campaign_id === cp.id ? ' selected' : '') + '>' + esc(cp.name || cp.id) + ' — ' + esc(campaignStatusLabel(cp.status)) + '</option>'; }).join('')
            : '<option value="">Esta conta não tem campanhas</option>';
        } catch (e) { selCampaign.innerHTML = '<option value="">Não foi possível carregar</option>'; showError(e.message); }
      }
      async function loadForms(pageId) {
        selForm.innerHTML = '<option value="">A carregar formulários…</option>';
        try {
          var f = await get('/api/crm/meta/oauth/forms?page_id=' + encodeURIComponent(pageId));
          var forms = f.forms || [];
          selForm.innerHTML = forms.length
            ? '<option value="">Escolhe o formulário</option>' + forms.map(function (fm) { return '<option value="' + esc(fm.id) + '"' + (m.form_id === fm.id ? ' selected' : '') + '>' + esc(fm.name || fm.id) + (fm.leads_count ? ' (' + fm.leads_count + ' leads)' : '') + '</option>'; }).join('')
            : '<option value="">Esta Página não tem formulários de leads</option>';
        } catch (e) { selForm.innerHTML = '<option value="">Não foi possível carregar</option>'; showError(e.message); }
      }
      $('#form-meta-select').addEventListener('submit', async function (e) {
        e.preventDefault();
        var campOpt = selCampaign.options[selCampaign.selectedIndex] || {};
        var pageOpt = selPage.options[selPage.selectedIndex] || {};
        var formOpt = selForm.options[selForm.selectedIndex] || {};
        var st = $('#select-status'); st.textContent = 'A guardar…';
        try {
          var r = await post('/api/crm/meta/oauth/select', {
            ad_account_id: selAccount.value,
            campaign_id: selCampaign.value, campaign_name: (campOpt.textContent || '').split(' — ')[0] || '',
            page_id: selPage.value, page_name: pageOpt.textContent || '',
            form_id: selForm.value, form_name: formOpt.textContent || '',
          });
          st.textContent = r.webhook_subscribed ? 'Ligado. Leads em tempo real ativos.' : 'Ligado. (O webhook em tempo real ainda não foi ativado — os leads chegam na sincronização.)';
          if (r.webhook_error) showError('Webhook: ' + r.webhook_error);
          toast('Conta, campanha e formulário guardados.');
          loadMetaInsights(insightsBox);
        } catch (err) { st.textContent = ''; showError(err.message); }
      });
    }
    $('#btn-import-csv').addEventListener('click', async function () {
      var file = $('#csv-file').files[0];
      if (!file) { showError('Escolhe primeiro um ficheiro CSV.'); return; }
      var text = await file.text();
      var rows = parseCsv(text);
      if (!rows.length) { showError('O ficheiro CSV não tem linhas válidas.'); return; }
      $('#csv-status').textContent = 'A importar ' + rows.length + ' linha(s)…';
      try { var r = await post('/api/crm/meta/import', { rows: rows }); $('#csv-status').textContent = 'Importação concluída: ' + (r.imported != null ? r.imported : rows.length) + ' linha(s) enviada(s).'; toast('Importação concluída.'); }
      catch (err) { $('#csv-status').textContent = ''; showError(err.message); }
    });
  }
  function parseCsv(text) {
    var lines = text.split(/\r?\n/).filter(function (l) { return l.trim() !== ''; });
    if (lines.length < 2) return [];
    function splitLine(line) {
      var out = [], cur = '', inQ = false;
      for (var i = 0; i < line.length; i++) {
        var ch = line[i];
        if (ch === '"') { if (inQ && line[i + 1] === '"') { cur += '"'; i++; } else inQ = !inQ; }
        else if (ch === ',' && !inQ) { out.push(cur); cur = ''; }
        else cur += ch;
      }
      out.push(cur); return out.map(function (s) { return s.trim(); });
    }
    var headers = splitLine(lines[0]);
    return lines.slice(1).map(function (line) {
      var cells = splitLine(line); var row = {};
      headers.forEach(function (h, i) { row[h] = cells[i] != null ? cells[i] : ''; });
      return row;
    });
  }

  /* ---------- Relatórios ---------- */
  async function renderReports(viewEl) {
    var campaigns = await get('/api/crm/meta/campaigns').catch(function () { return []; });
    var campList = Array.isArray(campaigns) ? campaigns : (campaigns.campaigns || []);
    viewEl.innerHTML = viewHead('Relatórios', 'Métricas das campanhas. Valores que o servidor não devolve aparecem como “—”.') +
      '<div class="card"><form id="form-report" class="form-row-3">' +
      '<label>Campanha<select name="campaign"><option value="">Todas</option>' + campList.map(function (c) { return '<option value="' + esc(c.id || c.name) + '">' + esc(c.name || c.id) + '</option>'; }).join('') + '</select></label>' +
      '<label>De<input type="date" name="from"></label><label>Até<input type="date" name="to"></label>' +
      '<div><button class="btn btn-gold" type="submit">Ver relatório</button> <button class="btn btn-outline" id="btn-export" type="button">Exportar CSV</button></div></form></div>' +
      '<div id="report-result" class="mt">' + emptyState('Escolhe os filtros e carrega em “Ver relatório”', 'Nenhum relatório carregado ainda.') + '</div>';
    var lastReport = null;
    $('#form-report').addEventListener('submit', async function (e) {
      e.preventDefault(); var v = formValues(e.target);
      var qs = new URLSearchParams(); if (v.campaign) qs.set('campaign', v.campaign); if (v.from) qs.set('from', v.from); if (v.to) qs.set('to', v.to);
      var box = $('#report-result'); box.innerHTML = loadingHtml('A carregar o relatório…');
      try {
        var r = await get('/api/crm/reports?' + qs.toString());
        lastReport = r; box.innerHTML = reportHtml(r);
      } catch (err) { box.innerHTML = '<p class="error-text">' + esc(err.message) + '</p>'; }
    });
    $('#btn-export').addEventListener('click', function () {
      if (!lastReport) { showError('Carrega primeiro um relatório para exportar.'); return; }
      var r = lastReport;
      var rows = [['Métrica', 'Valor'], ['Gasto (spend)', r.spend != null ? r.spend : ''], ['Impressões', r.impressions != null ? r.impressions : ''], ['Cliques', r.clicks != null ? r.clicks : ''], ['CPM', r.cpm != null ? r.cpm : ''], ['CTR', r.ctr != null ? r.ctr : ''], ['Custo por lead', r.cost_per_lead != null ? r.cost_per_lead : ''], ['Contactados', r.contacted != null ? r.contacted : ''], ['Valor ganho', r.won_value != null ? r.won_value : ''], ['ROAS', r.roas != null ? r.roas : '']];
      var csv = rows.map(function (row) { return row.map(function (c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(','); }).join('\n');
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
      a.download = 'relatorio-workhub.csv'; a.click(); URL.revokeObjectURL(a.href);
    });
  }
  function reportHtml(r) {
    r = r || {};
    function row(label, value, missing) {
      var isMissing = value == null || value === '';
      return '<div class="list-item"><span>' + esc(label) + '</span><span><strong>' + (isMissing ? '—' : esc(value)) + '</strong>' +
        (isMissing ? '<br><span class="small muted">' + esc(missing) + '</span>' : '') + '</span></div>';
    }
    return '<div class="card"><h3>Métricas da campanha</h3>' +
      row('Gasto', r.spend != null ? money(r.spend) : null, 'O servidor não devolveu o gasto desta campanha.') +
      row('Impressões', r.impressions != null ? num(r.impressions) : null, 'O servidor não devolveu as impressões.') +
      row('Cliques', r.clicks != null ? num(r.clicks) : null, 'O servidor não devolveu os cliques.') +
      row('CPM', r.cpm != null ? money(r.cpm) : null, 'Não é possível calcular o CPM sem gasto e impressões.') +
      row('CTR', r.ctr != null ? (Number(r.ctr).toLocaleString('pt-BR') + '%') : null, 'Não é possível calcular o CTR sem cliques e impressões.') +
      row('Custo por lead', r.cost_per_lead != null ? money(r.cost_per_lead) : null, 'Não é possível calcular o custo por lead sem gasto e número de leads.') +
      row('Contactados', r.contacted != null ? num(r.contacted) : null, 'O servidor não devolveu o número de leads contactados.') +
      row('Valor ganho', (r.won_sales_value_cents != null ? money(r.won_sales_value_cents / 100) : (r.won_value != null ? money(r.won_value) : null)), 'O servidor não devolveu o valor das vendas realizadas.') +
      row('ROAS', r.roas != null ? Number(r.roas).toLocaleString('pt-BR') : null, 'Não é possível calcular o ROAS sem valor ganho e gasto.') +
      '</div><p class="small muted mt">“—” significa que o valor não foi devolvido pelo servidor ou não pode ser calculado com os dados disponíveis. Nenhum valor é estimado.</p>';
  }

  /* ---------- WhatsApp ---------- */
  async function renderWhatsApp(viewEl) {
    if (waRefreshTimer) { clearInterval(waRefreshTimer); waRefreshTimer = null; }
    var hashQuery = (location.hash.split('?')[1] || '');
    var waResult = new URLSearchParams(hashQuery).get('wa');
    var resultNote = '';
    if (waResult === 'connected') resultNote = '<p class="ok-text">WhatsApp ligado ao Facebook. Agora escolhe a conta do WhatsApp Business e o número abaixo.</p>';
    else if (waResult === 'denied') resultNote = '<p class="error-text">A ligação ao Facebook foi cancelada. Podes tentar outra vez.</p>';
    else if (waResult === 'expired') resultNote = '<p class="error-text">A ligação expirou antes de terminar. Clica outra vez em "Conectar com o WhatsApp".</p>';
    else if (waResult === 'error') resultNote = '<p class="error-text">Não foi possível ligar ao Facebook. Verifica a app do Meta e tenta outra vez.</p>';
    else if (waResult === 'not_configured') resultNote = '<p class="error-text">A app do Meta ainda não está configurada pela Worklab. Fala com a Worklab.</p>';
    var settingsRes = await get('/api/crm/whatsapp/settings').catch(function () { return {}; });
    var s = (settingsRes && (settingsRes.settings || settingsRes)) || {};
    var configured = settingsRes && settingsRes.configured !== false;
    var status = String(s.status || 'link_only');
    var connected = status === 'connected';
    var tokenSaved = Boolean(s.token_saved);
    var convs = await get('/api/crm/whatsapp/conversations').catch(function () { return []; });
    var convList = Array.isArray(convs) ? convs : (convs.conversations || []);
    var replies = await get('/api/crm/whatsapp/quick-replies').catch(function () { return []; });
    var replyList = Array.isArray(replies) ? replies : (replies.quick_replies || replies.replies || []);
    var templates = [];
    if (connected) {
      var tRes = await get('/api/crm/whatsapp/templates').catch(function () { return {}; });
      templates = (tRes && tRes.templates) || [];
    }
    var statusLabel = { link_only: 'Só link (wa.me)', token_saved: 'Ligado ao Facebook — falta o número', pending_verification: 'Número por verificar', code_sent: 'Código enviado no WhatsApp', connected: 'Ligado', disconnected: 'Desligado' }[status] || status;
    var statusBadge = connected ? 'badge-green' : (status === 'code_sent' || status === 'pending_verification' ? 'badge-gold' : 'badge-grey');

    function convListHtml(list) {
      if (!list.length) return emptyState('Ainda não há conversas', 'As mensagens novas do WhatsApp vão aparecer aqui depois da ligação. As conversas antigas não aparecem: o Meta só entrega as mensagens novas, depois da ligação.');
      return list.map(function (c) {
        var unread = Number(c.unread_count || 0) > 0 ? '<span class="nav-badge">' + esc(c.unread_count) + '</span> ' : '';
        var win = c.window_open ? '<span class="badge badge-green">Janela aberta</span>' : '<span class="badge badge-grey">Janela fechada</span>';
        return '<div class="list-item"><span>' + unread + '<strong>' + esc(c.contact_name || c.lead_name || c.name || c.phone || 'Conversa') + '</strong><br><span class="small muted">' + esc(c.phone || '') + ' · ' + fmtDateTime(c.last_message_at || c.created_at || c.updated_at) + '</span><br><span class="small">' + esc(c.last_message || '') + '</span> ' + win + '</span><button class="btn btn-sm" data-conv="' + esc(c.id) + '">Ver</button></div>';
      }).join('');
    }

    var connectHtml = '';
    if (!configured) {
      connectHtml = '<p class="error-text">A app do Meta ainda não está configurada pela Worklab. Fala com a Worklab.</p>';
    } else if (!tokenSaved) {
      connectHtml = '<p class="small muted">Faz login com o Facebook da empresa e aprova as permissões do WhatsApp Business. O WorkHub nunca vê nem guarda a tua senha do Facebook.</p>' +
        '<button class="btn btn-facebook" id="btn-wa-connect" type="button">Conectar com o WhatsApp</button>';
    } else if (!connected && (status === 'token_saved' || status === 'disconnected' || status === 'link_only')) {
      connectHtml = '<p><span class="badge badge-green">Facebook ligado</span></p>' +
        '<p class="small muted">Escolhe a conta do WhatsApp Business e o número que queres ligar ao CRM.</p>' +
        '<form id="form-wa-select"><label>Conta do WhatsApp Business<select name="waba_id" id="sel-waba"><option value="">A carregar…</option></select></label>' +
        '<label>Número<select name="phone_number_id" id="sel-wa-number"><option value="">Escolhe primeiro a conta</option></select></label>' +
        '<button class="btn btn-gold" type="submit">Guardar número</button> <span id="wa-select-status" class="small muted"></span></form>';
    } else if (connected) {
      connectHtml = '<p><span class="badge badge-green">Ligado</span> ' + esc(s.display_name || s.phone_number || '') + '</p>' +
        (s.verified_at ? '<p class="small muted">Número verificado em: ' + fmtDateTime(s.verified_at) + '</p>' : '') +
        '<button class="btn btn-outline" id="btn-wa-diagnose" type="button">Testar ligação</button> ' +
        '<button class="btn btn-outline" id="btn-wa-disconnect" type="button">Desligar o WhatsApp</button>' +
        '<div id="wa-diagnose-result" class="mt"></div>';
    } else {
      // pending_verification ou code_sent: pedir / verificar o código.
      connectHtml = '<p><span class="badge badge-gold">' + esc(statusLabel) + '</span> ' + esc(s.display_name || s.phone_number || '') + '</p>' +
        '<p class="small muted">O código de verificação chega <strong>numa mensagem de WhatsApp</strong> para o número ' + esc(s.phone_number || '') + ' — <strong>não chega por SMS</strong>. Abre o WhatsApp nesse número e copia o código de 6 dígitos.</p>' +
        '<button class="btn btn-gold" id="btn-wa-code" type="button">Pedir código no WhatsApp</button> <span id="wa-code-status" class="small muted"></span>' +
        '<form id="form-wa-code" class="mt"><label>Código de 6 dígitos (chegou no WhatsApp)<input name="code" required inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456"></label>' +
        '<button class="btn btn-gold" type="submit">Verificar código</button></form>' +
        '<p class="small muted">O código expirou ou não chegou? Clica outra vez em "Pedir código no WhatsApp" para receber um novo.</p>';
    }
    if (connected) {
      connectHtml += '<p class="small muted mt">As mensagens novas chegam aqui em tempo real. As conversas antigas não aparecem: o Meta só entrega as mensagens novas, depois da ligação.</p>';
    }

    viewEl.innerHTML = viewHead('WhatsApp', 'Liga o WhatsApp Business, vê as conversas novas e responde direto no CRM.') + resultNote +
      '<p class="prep-note"><strong>Como funciona:</strong> ligas o número com o código que chega <strong>no WhatsApp</strong> (não por SMS). Depois, as mensagens novas aparecem aqui e respondes direto no CRM. <strong>Regra do Meta:</strong> a resposta livre só é possível nas 24 horas a seguir à última mensagem do cliente; fora desse prazo, só com um modelo aprovado — ou abres a conversa no WhatsApp normal, no telemóvel, onde não há esta regra.</p>' +
      '<div class="grid grid-2"><div class="card"><h3>Ligação do WhatsApp</h3>' +
      '<p>Estado: <span class="badge ' + statusBadge + '">' + esc(statusLabel) + '</span></p>' + connectHtml +
      '<details class="mt"><summary class="small">Ligação manual (só se o login pelo Facebook falhar)</summary>' +
      '<form id="form-wa-settings" class="mt"><label>Telefone<input name="phone" value="' + esc(s.phone_number || s.phone || '') + '" placeholder="+55 …"></label>' +
      '<label>ID da conta WhatsApp Business (WABA)<input name="waba_id" value="' + esc(s.waba_id || '') + '"></label>' +
      '<label>ID do número de telefone<input name="phone_number_id" value="' + esc(s.phone_number_id || s.phone_id || '') + '"></label>' +
      '<label>Token de utilizador do sistema (opcional)<input type="password" name="system_user_token" placeholder="Só se a Worklab te pedir para colar aqui"></label>' +
      '<button class="btn" type="submit">Guardar definições</button></form></details></div>' +
      '<div><div class="card"><h3>Conversas</h3><button class="btn btn-sm" id="btn-wa-refresh" type="button">Atualizar</button><div id="wa-conv-list" class="mt">' + convListHtml(convList) + '</div>' +
      '<form id="form-conv" class="mt"><label>Nova conversa — telefone ou nome do lead<input name="phone" required placeholder="+55 …"></label><button class="btn" type="submit">Criar conversa</button></form></div>' +
      '<div class="card mt"><h3>Respostas rápidas</h3><div id="replies-list">' +
      (replyList.length ? replyList.map(function (r) { return '<div class="list-item"><span><strong>' + esc(r.title || r.shortcut || '') + '</strong><br><span class="small muted">' + esc(r.body || r.text || r.message || '') + '</span></span><button class="btn btn-sm btn-danger" data-del-reply="' + esc(r.id) + '">Eliminar</button></div>'; }).join('') : emptyState('Ainda não há respostas rápidas', 'Cria a primeira resposta rápida abaixo.')) + '</div>' +
      '<form id="form-reply" class="mt"><label>Título<input name="title" required></label><label>Texto<textarea name="text" rows="2" required></textarea></label><button class="btn" type="submit">Guardar resposta rápida</button></form></div></div></div>' +
      '<div class="card mt" id="conv-detail">' + emptyState('Escolhe uma conversa', 'O histórico de mensagens aparece aqui.') + '</div>';

    // Atualiza só a lista de conversas a cada 30 s (as mensagens novas
    // chegam pelo webhook; a conversa aberta não é interrompida).
    waRefreshTimer = setInterval(async function () {
      try {
        var fresh = await get('/api/crm/whatsapp/conversations');
        var list = Array.isArray(fresh) ? fresh : (fresh.conversations || []);
        var box = $('#wa-conv-list');
        if (box) box.innerHTML = convListHtml(list);
      } catch (e) { /* fica a lista que já está no ecrã */ }
    }, 30000);

    var btnConnect = $('#btn-wa-connect');
    if (btnConnect) btnConnect.addEventListener('click', async function () {
      btnConnect.disabled = true; btnConnect.textContent = 'A abrir o Facebook…';
      try {
        var r = await post('/api/crm/whatsapp/oauth/start', {});
        if (r && r.url) window.location.href = r.url;
      } catch (err) { showError(err.message); btnConnect.disabled = false; btnConnect.textContent = 'Conectar com o WhatsApp'; }
    });
    var btnCode = $('#btn-wa-code');
    if (btnCode) btnCode.addEventListener('click', async function () {
      btnCode.disabled = true; btnCode.textContent = 'A pedir o código…';
      try {
        var r = await post('/api/crm/whatsapp/request-code', {});
        $('#wa-code-status').textContent = (r && r.message) || 'Código pedido. Vê o WhatsApp nesse número — não chega por SMS.';
        toast('Código enviado no WhatsApp.');
      } catch (err) { showError(err.message); }
      btnCode.disabled = false; btnCode.textContent = 'Pedir código no WhatsApp';
    });
    var formCode = $('#form-wa-code');
    if (formCode) formCode.addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      try {
        var r = await post('/api/crm/whatsapp/verify-code', { code: v.code });
        toast((r && r.message) || 'Número verificado. WhatsApp ligado.');
        route();
      } catch (err) { showError(err.message); }
    });
    var btnDiagnose = $('#btn-wa-diagnose');
    if (btnDiagnose) btnDiagnose.addEventListener('click', async function () {
      var box = $('#wa-diagnose-result'); box.innerHTML = loadingHtml('A testar a ligação…');
      try {
        var r = await get('/api/crm/whatsapp/diagnose');
        var steps = (r && r.steps) || [];
        box.innerHTML = steps.length ? steps.map(function (st) {
          return '<div class="list-item"><span><span class="' + (st.ok ? 'diag-ok' : 'diag-bad') + '">' + (st.ok ? '✓' : '✕') + '</span> <strong>' + esc(st.label) + '</strong><br><span class="small muted">' + esc(st.detail || '') + '</span></span></div>';
        }).join('') : '<p class="small muted">Sem resultado.</p>';
      } catch (err) { box.innerHTML = '<p class="error-text">' + esc(err.message) + '</p>'; }
    });
    var btnDisconnect = $('#btn-wa-disconnect');
    if (btnDisconnect) btnDisconnect.addEventListener('click', async function () {
      if (!btnDisconnect.dataset.armed) {
        btnDisconnect.dataset.armed = '1'; btnDisconnect.dataset.origText = btnDisconnect.textContent;
        btnDisconnect.textContent = 'Clica outra vez para confirmar';
        setTimeout(function () { delete btnDisconnect.dataset.armed; btnDisconnect.textContent = btnDisconnect.dataset.origText || 'Desligar o WhatsApp'; }, 4000);
        return;
      }
      try { await post('/api/crm/whatsapp/disconnect', {}); toast('WhatsApp desligado.'); route(); }
      catch (err) { showError(err.message); }
    });
    var selWaba = $('#sel-waba');
    if (selWaba) {
      var wabaData = [];
      try {
        var w = await get('/api/crm/whatsapp/wabas');
        wabaData = (w && w.wabas) || [];
      } catch (err) { selWaba.innerHTML = '<option value="">' + esc(err.message) + '</option>'; }
      selWaba.innerHTML = '<option value="">Escolhe a conta</option>' + wabaData.map(function (a) { return '<option value="' + esc(a.id) + '">' + esc((a.name || a.id) + (a.business_name ? ' · ' + a.business_name : '')) + '</option>'; }).join('');
      if (s.waba_id) selWaba.value = s.waba_id;
      var selNum = $('#sel-wa-number');
      var fillNumbers = function () {
        var a = wabaData.find(function (x) { return String(x.id) === String(selWaba.value); });
        var nums = (a && a.phone_numbers) || [];
        selNum.innerHTML = nums.length ? '<option value="">Escolhe o número</option>' + nums.map(function (n) { return '<option value="' + esc(n.id) + '" data-phone="' + esc(n.display_phone_number || '') + '" data-name="' + esc(n.verified_name || '') + '">' + esc((n.display_phone_number || n.id) + (n.code_verification_status ? ' · ' + n.code_verification_status : '')) + '</option>'; }).join('') : '<option value="">Esta conta não tem números</option>';
        if (s.phone_number_id) selNum.value = s.phone_number_id;
      };
      selWaba.addEventListener('change', fillNumbers);
      fillNumbers();
      var formSelect = $('#form-wa-select');
      if (formSelect) formSelect.addEventListener('submit', async function (e) {
        e.preventDefault();
        var v = formValues(e.target);
        var opt = selNum.options[selNum.selectedIndex];
        try {
          var r = await post('/api/crm/whatsapp/select', {
            waba_id: v.waba_id, phone_number_id: v.phone_number_id,
            phone_number: opt ? opt.dataset.phone : null, display_name: opt ? opt.dataset.name : null,
          });
          if (r && r.webhook_error) showError(r.webhook_error);
          if (r && r.verified) { toast('Número já verificado. WhatsApp ligado.'); }
          else { toast('Número guardado. Agora pede o código no WhatsApp.'); }
          route();
        } catch (err) { showError(err.message); }
      });
    }
    $('#form-conv').addEventListener('submit', async function (e) {
      e.preventDefault();
      try { await post('/api/crm/whatsapp/conversations', formValues(e.target)); toast('Conversa criada.'); route(); } catch (err) { showError(err.message); }
    });
    $('#form-reply').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      try { await post('/api/crm/whatsapp/quick-replies', { title: v.title, body: v.text }); toast('Resposta rápida guardada.'); route(); } catch (err) { showError(err.message); }
    });
    $('#form-wa-settings').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target);
      try { await put('/api/crm/whatsapp/settings', { phone_number: v.phone || null, waba_id: v.waba_id || null, phone_number_id: v.phone_number_id || null, system_user_token: v.system_user_token || null }); toast('Definições guardadas.'); route(); } catch (err) { showError(err.message); }
    });
    $('#btn-wa-refresh').addEventListener('click', function () { route(); });
    $all('[data-del-reply]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await del('/api/crm/whatsapp/quick-replies/' + encodeURIComponent(b.dataset.delReply)); toast('Resposta rápida eliminada.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
    $all('[data-conv]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () { await loadConversation(b.dataset.conv); });
    });
    async function loadConversation(id) {
      var box = $('#conv-detail'); box.innerHTML = loadingHtml('A carregar a conversa…');
      try {
        var res = await get('/api/crm/whatsapp/conversations/' + encodeURIComponent(id) + '/messages');
        var list = Array.isArray(res) ? res : (res.messages || []);
        var windowOpen = res && res.window_open;
        var windowUntil = res && res.window_until;
        var conv = convList.find(function (c) { return String(c.id) === String(id); });
        var phone = conv ? (conv.phone || conv.contact || '') : '';
        var statusLabel = { sent: 'Enviada', delivered: 'Entregue', read: 'Lida', received: 'Recebida' };
        box.innerHTML = '<h3>' + esc(conv ? (conv.contact_name || conv.lead_name || conv.name || conv.phone || 'Conversa') : 'Conversa') + '</h3>' +
          (windowOpen ? '<p><span class="badge badge-green">Janela de 24 h aberta</span> <span class="small muted">Resposta livre até ' + fmtDateTime(windowUntil) + '</span></p>'
            : '<p class="prep-note"><strong>Janela de 24 h fechada.</strong> A última mensagem do cliente foi há mais de 24 h: já não dá para enviar texto livre pelo CRM. Escolhe um modelo aprovado abaixo, ou abre a conversa no WhatsApp normal, no telemóvel, onde não há esta regra.</p>') +
          (list.length ? list.map(function (m) {
            var cls = m.direction === 'out' ? 'wa-msg-out' : 'wa-msg-in';
            return '<div class="wa-msg ' + cls + '"><div>' + esc(m.text || m.body || m.message || '') + '</div><div class="small muted">' + fmtDateTime(m.created_at) + (m.direction === 'out' && m.status ? ' · ' + esc(statusLabel[m.status] || m.status) : '') + (m.template_name ? ' · Modelo: ' + esc(m.template_name) : '') + '</div></div>';
          }).join('') : emptyState('Ainda não há mensagens nesta conversa', 'O histórico aparece aqui quando houver mensagens.')) +
          (phone ? '<div class="actions mt"><a class="btn btn-gold" target="_blank" rel="noopener" href="https://wa.me/' + phoneDigits(phone) + '">Abrir no WhatsApp</a></div>' : '') +
          (connected ? '<form id="form-msg" class="mt">' +
            (windowOpen ? '' : '<label>Modelo aprovado (obrigatório fora da janela de 24 h)<select name="template_name"><option value="">Escolhe um modelo</option>' + templates.map(function (t) { return '<option value="' + esc(t.name) + '">' + esc(t.name + ' (' + (t.language || 'pt_BR') + ')') + '</option>'; }).join('') + '</select></label>') +
            '<label>Mensagem<textarea name="text" rows="2" ' + (windowOpen ? 'required' : '') + ' placeholder="Escreve a resposta…"></textarea></label>' +
            '<label>Resposta rápida<select name="quick"><option value="">—</option>' + replyList.map(function (r) { return '<option value="' + esc(r.body || r.text || '') + '">' + esc(r.title || '') + '</option>'; }).join('') + '</select></label>' +
            '<button class="btn btn-gold" type="submit">Enviar pelo WhatsApp</button> <span class="small muted">Envia pelo CRM, sem sair daqui.</span></form>'
            : '<p class="small muted">Liga o WhatsApp acima para responderes direto no CRM. Por agora, usa o botão "Abrir no WhatsApp".</p>');
        var formMsg = $('#form-msg');
        if (formMsg) {
          var quickSel = formMsg.querySelector('select[name="quick"]');
          var textArea = formMsg.querySelector('textarea[name="text"]');
          if (quickSel) quickSel.addEventListener('change', function () { if (quickSel.value) textArea.value = quickSel.value; });
          formMsg.addEventListener('submit', async function (e) {
            e.preventDefault();
            var v = formValues(e.target);
            try {
              await post('/api/crm/whatsapp/conversations/' + encodeURIComponent(id) + '/messages', { body: v.text || null, template_name: v.template_name || null });
              toast('Mensagem enviada pelo WhatsApp.');
              loadConversation(id);
            } catch (err) { showError(err.message); }
          });
        }
      } catch (e) { box.innerHTML = '<p class="error-text">' + esc(e.message) + '</p>'; }
    }
  }

  function renderTeamView(viewEl) {
    return renderCompany(viewEl).then(function () {
      var t = document.getElementById('team-card');
      if (t && typeof t.scrollIntoView === 'function') t.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }

  /* ---------- Empresa ---------- */
  async function renderCompany(viewEl) {
    var company = await get('/api/crm/company').catch(function () { return null; });
    var c = (company && (company.company || company)) || session.company || {};
    cachedFields = null;
    var fields = await getCustomFields();
    var team = await get('/api/crm/team').catch(function () { return []; });
    var teamList = Array.isArray(team) ? team : (team.team || team.members || []);
    viewEl.innerHTML = viewHead('Empresa', 'Dados da empresa e campos personalizados do CRM.') +
      '<div class="grid grid-2"><div class="card"><h3>Dados da empresa</h3>' +
      '<form id="form-company-client"><label>Nome da empresa<input name="name" required value="' + esc(c.name || '') + '"></label>' +
      '<label>E-mail<input type="email" name="email" value="' + esc(c.email || '') + '"></label>' +
      '<label>Telefone<input name="phone" value="' + esc(c.phone || '') + '"></label>' +
      '<label>Segmento<input name="segment" value="' + esc(c.segment || '') + '"></label>' +
      '<button class="btn btn-gold" type="submit">Guardar dados</button></form></div>' +
      '<div class="card"><h3>Campos personalizados</h3><p class="small muted">Os campos aqui criados aparecem nos leads desta empresa e só nesta empresa.</p>' +
      (fields.length ? fields.map(function (f) { return '<div class="list-item"><span><strong>' + esc(f.label || f.name) + '</strong><br><span class="small muted">' + esc(f.type || '') + '</span></span><button class="btn btn-sm btn-danger" data-del-field="' + esc(f.id) + '">Eliminar</button></div>'; }).join('') : emptyState('Ainda não há campos personalizados', 'Cria o primeiro campo abaixo — por exemplo, data da viagem ou nome do pet.')) +
      '<form id="form-field" class="mt"><label>Nome do campo<input name="label" required placeholder="Ex.: Data da viagem"></label>' +
      '<label>Tipo<select name="type"><option value="text">Texto</option><option value="date">Data</option><option value="number">Número</option></select></label>' +
      '<button class="btn" type="submit">Criar campo</button></form></div></div>' +
      '<div class="card mt" id="team-card"><h3>Equipa</h3>' +
      (teamList.length ? teamList.map(function (m) { return '<div class="list-item"><span><strong>' + esc(m.name || m.email || 'Membro') + '</strong><br><span class="small muted">' + esc(m.role || m.email || '') + '</span></span></div>'; }).join('') : emptyState('Ainda não há membros na equipa', 'Adiciona o primeiro membro abaixo.')) +
      '<form id="form-team" class="mt"><label>Nome<input name="name" required></label><label>E-mail<input type="email" name="email" required></label><label>Função<input name="role" placeholder="Ex.: Comercial"></label><button class="btn" type="submit">Adicionar membro</button></form></div>';
    $('#form-company-client').addEventListener('submit', async function (e) {
      e.preventDefault();
      try { await put('/api/crm/company', formValues(e.target)); toast('Dados da empresa guardados.'); } catch (err) { showError(err.message); }
    });
    $('#form-field').addEventListener('submit', async function (e) {
      e.preventDefault(); var v = formValues(e.target); v.name = v.label;
      try { await post('/api/crm/custom-fields', v); cachedFields = null; toast('Campo personalizado criado.'); route(); } catch (err) { showError(err.message); }
    });
    $all('[data-del-field]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Eliminar este campo personalizado? Os valores já registados nesse campo deixam de ser mostrados.')) return;
        try { await del('/api/crm/custom-fields/' + encodeURIComponent(b.dataset.delField)); cachedFields = null; toast('Campo eliminado.'); route(); }
        catch (e) { showError(e.message); }
      });
    });
    $('#form-team').addEventListener('submit', async function (e) {
      e.preventDefault();
      try { await post('/api/crm/team', formValues(e.target)); toast('Membro adicionado à equipa.'); route(); } catch (err) { showError(err.message); }
    });
  }

  /* ---------- Projetos ---------- */
  async function renderProjects(viewEl) {
    var projects = await get('/api/crm/projects').catch(function () { return []; });
    var list = Array.isArray(projects) ? projects : (projects.projects || []);
    var members = await get('/api/crm/internal-members').catch(function () { return []; });
    var memberList = Array.isArray(members) ? members : (members.members || []);
    viewEl.innerHTML = viewHead('Projetos', 'Projetos internos da agência: tarefas, modelos de onboarding e equipa interna.') +
      '<div class="grid grid-2"><div class="card"><h3>Novo projeto</h3><form id="form-project">' +
      '<label>Nome do projeto<input name="name" required placeholder="Ex.: Onboarding — Cliente X"></label>' +
      '<label>Empresa / cliente<input name="company" placeholder=""></label>' +
      '<label>Modelo de onboarding<select name="template"><option value="">— Sem modelo —</option>' + TEMPLATES.map(function (t) { return '<option value="' + t[0] + '">' + esc(t[1]) + '</option>'; }).join('') + '</select></label>' +
      '<button class="btn btn-gold" type="submit">Criar projeto</button></form>' +
      '<p class="form-hint">Os modelos criam as tarefas de onboarding de tráfego pago, social media, landing page ou audiovisual.</p></div>' +
      '<div class="card"><h3>Equipa interna</h3>' +
      (memberList.length ? memberList.map(function (m) { return '<div class="list-item"><span><strong>' + esc(m.name || m.email || 'Membro') + '</strong><br><span class="small muted">' + esc(m.role || m.email || '') + '</span></span></div>'; }).join('') : emptyState('Ainda não há membros internos registados', 'Adiciona o primeiro membro interno abaixo.')) +
      '<form id="form-member" class="mt"><label>Nome<input name="name" required></label><label>Função<input name="role" placeholder="Ex.: Gestor de tráfego"></label><button class="btn" type="submit">Adicionar membro interno</button></form></div></div>' +
      '<h2>Minhas tarefas</h2><div id="my-tasks">' + loadingHtml('A carregar as tarefas…') + '</div>' +
      '<h2>Projetos</h2><div id="projects-list">' +
      (list.length ? list.map(projectCard).join('') : emptyState('Ainda não há projetos', 'Cria o primeiro projeto no formulário acima.')) + '</div>';
    $('#form-project').addEventListener('submit', async function (e) {
      e.preventDefault(); var v = formValues(e.target);
      try {
        var created = await post('/api/crm/projects', { title: v.name });
        var pid = (created && (created.project || created)) ? (created.project || created).id : null;
        if (v.template && pid) await post('/api/crm/projects/' + encodeURIComponent(pid) + '/apply-template', { template: v.template });
        toast('Projeto criado.'); route();
      } catch (err) { showError(err.message); }
    });
    $('#form-member').addEventListener('submit', async function (e) {
      e.preventDefault();
      try { await post('/api/crm/internal-members', formValues(e.target)); toast('Membro interno adicionado.'); route(); } catch (err) { showError(err.message); }
    });
    // Minhas tarefas: agrega as tarefas de todos os projetos
    try {
      var all = [];
      for (var i = 0; i < list.length; i++) {
        var t = await get('/api/crm/projects/' + encodeURIComponent(list[i].id) + '/tasks').catch(function () { return []; });
        var arr = Array.isArray(t) ? t : (t.tasks || []);
        arr.forEach(function (task) { task._project = list[i].title || list[i].name; task._pid = list[i].id; all.push(task); });
      }
      var mine = all.filter(function (t) { return t.status !== 'done'; });
      $('#my-tasks').innerHTML = mine.length ? mine.map(function (t) {
        return '<div class="list-item"><span><strong>' + esc(t.title || t.name || 'Tarefa') + '</strong><br><span class="small muted">' + esc(t._project || '') + ' · ' + esc(TASK_LABEL[t.status] || t.status || '') + '</span></span>' +
          '<select data-task-status data-pid="' + esc(t._pid) + '" data-tid="' + esc(t.id) + '">' + TASK_STATUSES.map(function (s) { return '<option value="' + s[0] + '"' + (t.status === s[0] ? ' selected' : '') + '>' + esc(s[1]) + '</option>'; }).join('') + '</select></div>';
      }).join('') : emptyState('Sem tarefas pendentes', 'Não há tarefas por concluir nos projetos.');
    } catch (e) { $('#my-tasks').innerHTML = '<p class="error-text">' + esc(e.message) + '</p>'; }
    $all('[data-task-status]', viewEl).forEach(function (sel) {
      sel.addEventListener('change', async function () {
        try { await post('/api/crm/projects/' + encodeURIComponent(sel.dataset.pid) + '/tasks/' + encodeURIComponent(sel.dataset.tid) + '/status', { status: sel.value }); toast('Tarefa atualizada.'); }
        catch (err) { showError(err.message); }
      });
    });
    $all('[data-project]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () { await loadProjectTasks(b.dataset.project); });
    });
    $all('[data-apply-template]', viewEl).forEach(function (sel) {
      sel.addEventListener('change', async function () {
        if (!sel.value) return;
        try { await post('/api/crm/projects/' + encodeURIComponent(sel.dataset.applyTemplate) + '/apply-template', { template: sel.value }); toast('Modelo aplicado ao projeto.'); route(); }
        catch (err) { showError(err.message); sel.value = ''; }
      });
    });
  }
  function projectCard(p) {
    return '<div class="card mt"><div class="list-item"><span><strong>' + esc(p.title || p.name || 'Projeto') + '</strong><br><span class="small muted">' + esc(p.status || '') + '</span></span>' +
      '<span><select data-apply-template="' + esc(p.id) + '" aria-label="Aplicar modelo"><option value="">Aplicar modelo…</option>' + TEMPLATES.map(function (t) { return '<option value="' + t[0] + '">' + esc(t[1]) + '</option>'; }).join('') + '</select> ' +
      '<button class="btn btn-sm" data-project="' + esc(p.id) + '">Ver tarefas</button></span></div>' +
      '<div id="tasks-' + esc(p.id) + '"></div></div>';
  }
  async function loadProjectTasks(pid) {
    var box = $('#tasks-' + CSS.escape(pid)) || document.getElementById('tasks-' + pid);
    if (!box) return;
    box.innerHTML = loadingHtml('A carregar as tarefas…');
    try {
      var t = await get('/api/crm/projects/' + encodeURIComponent(pid) + '/tasks');
      var arr = Array.isArray(t) ? t : (t.tasks || []);
      box.innerHTML = '<div class="kanban mt">' + TASK_STATUSES.map(function (st) {
        var col = arr.filter(function (x) { return (x.status || 'todo') === st[0]; });
        return '<div class="kanban-col"><h3>' + esc(st[1]) + ' <span>' + col.length + '</span></h3>' +
          col.map(function (task) { return '<div class="kanban-card"><strong>' + esc(task.title || task.name || 'Tarefa') + '</strong><br><span class="small muted">' + esc(task.assignee || task.owner || '') + ' · ' + fmtDate(task.due_date) + '</span></div>'; }).join('') + '</div>';
      }).join('') + '</div>' +
        '<form class="inline-form mt" data-new-task="' + esc(pid) + '"><label>Nova tarefa<input name="title" required placeholder="Ex.: Criar conta de anúncios"></label><label>Responsável<input name="assignee" placeholder=""></label><button class="btn" type="submit">Adicionar tarefa</button></form>';
      var f = box.querySelector('[data-new-task]');
      f.addEventListener('submit', async function (e) {
        e.preventDefault();
        try { await post('/api/crm/projects/' + encodeURIComponent(pid) + '/tasks', formValues(f)); toast('Tarefa adicionada.'); loadProjectTasks(pid); }
        catch (err) { showError(err.message); }
      });
    } catch (e) { box.innerHTML = '<p class="error-text">' + esc(e.message) + '</p>'; }
  }

  /* ---------- Etapa 01.2: colaboradores internos ---------- */
  var PERM_MODULE_LABELS = [['crm','CRM'],['comercial','Comercial'],['clientes','Clientes'],['projetos','Projetos'],['tarefas','Tarefas'],['financeiro','Financeiro'],['contratos','Contratos'],['meta_ads','Meta Ads'],['whatsapp','WhatsApp'],['relatorios','Relatórios'],['ai_studio','WorkLab AI Studio'],['configuracoes','Configurações administrativas']];
  async function renderOwnerTeam(viewEl) {
    var data = await get('/api/owner/internal-users');
    var companiesRes = await get('/api/owner/companies').catch(function () { return { companies: [] }; });
    var users = data.users || [], departments = data.departments || [], companies = companiesRes.companies || [];
    function permCheckboxes(selected) {
      return PERM_MODULE_LABELS.map(function (m) {
        return '<div class="list-item"><span>' + esc(m[1]) + '</span><span>' +
          ['read','write'].map(function (op) {
            var key = m[0] + ':' + op;
            return '<label style="display:inline-flex;gap:4px;margin-left:10px"><input type="checkbox" name="perm" value="' + key + '"' + (selected.indexOf(key) >= 0 ? ' checked' : '') + '> ' + (op === 'read' ? 'ver' : 'editar') + '</label>';
          }).join('') + '</span></div>';
      }).join('');
    }
    function companyCheckboxes(selected) {
      return companies.length ? companies.map(function (c) {
        return '<label style="display:block"><input type="checkbox" name="company" value="' + esc(c.id) + '"' + (selected.indexOf(c.id) >= 0 ? ' checked' : '') + '> ' + esc(c.name) + '</label>';
      }).join('') : '<p class="muted small">Sem empresas cadastradas.</p>';
    }
    viewEl.innerHTML = viewHead('Colaboradores', 'Equipa interna da WorkLab: login individual, departamento, clientes vinculados e permissões por módulo. Financeiro, contratos e configurações só com autorização explícita.') +
      '<div class="grid grid-2"><div class="card"><h3>Novo colaborador</h3><form id="form-internal-user">' +
      '<label>Nome<input name="name" required></label>' +
      '<label>E-mail<input name="email" type="email" required placeholder="nome@worklab.com.br"></label>' +
      '<label>Senha inicial (mín. 8)<input name="password" type="password" required minlength="8"></label>' +
      '<label>Departamento<select name="department"><option value="">— Sem departamento —</option>' + departments.map(function (d) { return '<option>' + esc(d) + '</option>'; }).join('') + '</select></label>' +
      '<label>Papel-modelo<select name="role"><option value="colaborador">Colaborador</option><option value="comercial">Comercial</option><option value="marketing">Marketing</option><option value="gestor">Gestor</option></select></label>' +
      '<h4>Permissões por módulo</h4><p class="form-hint">Se marcar permissões, elas substituem o papel-modelo. Sem marcar nada, vale o papel-modelo (sem financeiro/contratos).</p>' + permCheckboxes([]) +
      '<h4>Clientes vinculados</h4>' + companyCheckboxes([]) +
      '<button class="btn btn-gold mt" type="submit">Cadastrar colaborador</button></form></div>' +
      '<div class="card"><h3>Equipa (' + users.length + ')</h3>' +
      (users.length ? users.map(function (u) {
        return '<div class="list-item"><span><strong>' + esc(u.name) + '</strong> ' + (u.active === false ? '<span class="badge">desativado</span>' : '<span class="badge">ativo</span>') +
          '<br><span class="small muted">' + esc(u.email) + ' · ' + esc(u.department || 'sem departamento') + ' · ' + esc(u.role || '') + '</span>' +
          '<br><span class="small muted">Permissões: ' + esc((u.effective_permissions || []).join(', ') || 'nenhuma') + '</span>' +
          '<br><span class="small muted">Clientes vinculados: ' + ((u.company_ids || []).length) + (u.last_login_at ? ' · último acesso ' + fmtDateTime(u.last_login_at) : ' · ainda não entrou') + '</span></span>' +
          '<span><button class="btn btn-sm" data-edit-user="' + esc(u.id) + '">Editar</button> ' +
          '<button class="btn btn-sm btn-outline" data-toggle-user="' + esc(u.id) + '" data-active="' + (u.active === false ? '0' : '1') + '">' + (u.active === false ? 'Ativar' : 'Desativar') + '</button> ' +
          '<button class="btn btn-sm btn-outline" data-history-user="' + esc(u.id) + '">Histórico</button></span></div>';
      }).join('') : emptyState('Ainda não há colaboradores', 'Cadastra o primeiro colaborador no formulário ao lado.')) +
      '<div id="user-history"></div></div></div>';
    function collect(form) {
      var v = formValues(form);
      v.permissions = $all('input[name="perm"]:checked', form).map(function (i) { return i.value; });
      v.company_ids = $all('input[name="company"]:checked', form).map(function (i) { return i.value; });
      return v;
    }
    $('#form-internal-user').addEventListener('submit', async function (e) {
      e.preventDefault();
      try { await post('/api/owner/internal-users', collect(e.target)); toast('Colaborador cadastrado.'); route(); }
      catch (err) { showError(err.message); }
    });
    $all('[data-toggle-user]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        var act = b.dataset.active === '1' ? 'deactivate' : 'activate';
        try { var r = await post('/api/owner/internal-users/' + encodeURIComponent(b.dataset.toggleUser) + '/' + act, {});
          toast(act === 'deactivate' ? 'Colaborador desativado e sessões revogadas (' + (r.sessions_revoked || 0) + ').' : 'Colaborador ativado.'); route();
        } catch (err) { showError(err.message); }
      });
    });
    $all('[data-history-user]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try {
          var r = await get('/api/owner/internal-users/' + encodeURIComponent(b.dataset.historyUser) + '/history');
          $('#user-history').innerHTML = '<h4>Histórico de acessos e alterações</h4>' + ((r.history || []).length
            ? r.history.map(function (h) { return '<div class="list-item"><span>' + esc(h.action) + '<br><span class="small muted">' + esc(h.actor || '') + ' · ' + esc(h.detail || '') + '</span></span><span class="small muted">' + fmtDateTime(h.created_at) + '</span></div>'; }).join('')
            : '<p class="muted small">Sem registos ainda.</p>');
        } catch (err) { showError(err.message); }
      });
    });
    $all('[data-edit-user]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () {
        var u = users.find(function (x) { return String(x.id) === String(b.dataset.editUser); });
        if (!u) return;
        openModal('<h3>Editar colaborador</h3><form id="form-edit-user">' +
          '<label>Nome<input name="name" required value="' + esc(u.name) + '"></label>' +
          '<label>E-mail<input name="email" type="email" required value="' + esc(u.email) + '"></label>' +
          '<label>Nova senha (opcional)<input name="password" type="password" minlength="8" placeholder="Deixar vazio para manter"></label>' +
          '<label>Departamento<select name="department"><option value="">— Sem departamento —</option>' + departments.map(function (d) { return '<option' + (u.department === d ? ' selected' : '') + '>' + esc(d) + '</option>'; }).join('') + '</select></label>' +
          '<label>Papel-modelo<select name="role">' + ['colaborador','comercial','marketing','gestor'].map(function (r) { return '<option value="' + r + '"' + (u.role === r ? ' selected' : '') + '>' + r + '</option>'; }).join('') + '</select></label>' +
          '<h4>Permissões por módulo</h4>' + permCheckboxes(u.permissions || []) +
          '<h4>Clientes vinculados</h4>' + companyCheckboxes(u.company_ids || []) +
          '<button class="btn btn-gold mt" type="submit">Guardar</button></form>');
        $('#form-edit-user').addEventListener('submit', async function (e) {
          e.preventDefault(); var v = collect(e.target); if (!v.password) delete v.password;
          try { await put('/api/owner/internal-users/' + encodeURIComponent(u.id), v); closeModal(); toast('Colaborador atualizado.'); route(); }
          catch (err) { showError(err.message); }
        });
      });
    });
  }
  async function renderInternalOverview(viewEl) {
    var me = await get('/api/internal/me');
    var user = me.user || session.user || {};
    var body = '<div class="card"><h3>' + esc(user.name || 'Colaborador') + '</h3><p class="muted">' +
      esc(user.email || '') + ' · ' + esc(user.department || 'sem departamento') + '</p>' +
      '<p class="small muted">Módulos autorizados: ' + esc((user.effective_permissions || []).join(', ') || 'nenhum ainda — peça ao proprietário') + '</p></div>';
    try {
      var o = await get('/api/internal/overview');
      body += '<div class="grid grid-3 mt">' + statCard('Clientes vinculados', o.companies, '') + statCard('Leads desses clientes', o.leads, '') + statCard('Projetos visíveis', o.projects, '') + '</div>';
    } catch (e) { body += '<p class="muted mt">Sem permissão de CRM para ver o resumo.</p>'; }
    viewEl.innerHTML = viewHead('Visão geral', 'Área do colaborador WorkLab — só módulos e clientes autorizados.') + body;
  }
  async function renderInternalCompanies(viewEl) {
    var r = await get('/api/internal/companies');
    var list = r.companies || [];
    viewEl.innerHTML = viewHead('Clientes', 'Apenas clientes vinculados a si pelo proprietário.') +
      (list.length ? '<div class="grid grid-2">' + list.map(function (c) { return companyCard(c, false); }).join('') + '</div>'
        : emptyState('Nenhum cliente vinculado', 'O proprietário ainda não vinculou clientes ao seu acesso.'));
  }
  /* ---------- Etapa 01.3: Departamentos, Projetos e Central de Tarefas ---------- */
  var OPS_TASK_STATUS = [['pendente','Pendente'],['planejada','Planejada'],['em_andamento','Em andamento'],['aguardando_informacoes','Aguardando informações'],['aguardando_execucao_humana','Aguardando execução humana'],['em_revisao','Em revisão'],['aguardando_aprovacao','Aguardando aprovação'],['aprovada','Aprovada'],['concluida','Concluída'],['cancelada','Cancelada']];
  var OPS_PROJECT_STATUS = [['planejado','Planejado'],['em_andamento','Em andamento'],['pausado','Pausado'],['em_revisao','Em revisão'],['concluido','Concluído'],['cancelado','Cancelado']];
  var OPS_PRIORITY = [['baixa','Baixa'],['normal','Normal'],['alta','Alta'],['urgente','Urgente']];
  var opsState = { tab: 'tarefas', view: 'lista', group: '', filters: {} };
  function opsOptions(list, selected, emptyLabel) {
    return (emptyLabel ? '<option value="">' + esc(emptyLabel) + '</option>' : '') + list.map(function (o) {
      var v = Array.isArray(o) ? o[0] : o.id, l = Array.isArray(o) ? o[1] : o.name;
      return '<option value="' + esc(v) + '"' + (String(selected || '') === String(v) ? ' selected' : '') + '>' + esc(l) + '</option>';
    }).join('');
  }
  function opsLabel(list, v) { var f = list.filter(function (o) { return o[0] === v; })[0]; return f ? f[1] : (v || '—'); }
  async function renderInternalProjects(viewEl) {
    var isOwner = session.scope === 'owner';
    var data = await Promise.all([
      get('/api/internal/departments?limit=100').catch(function () { return { departments: [] }; }),
      get('/api/internal/projects?limit=200').catch(function () { return { projects: [] }; }),
      get('/api/internal/templates?active=true').catch(function () { return { templates: [] }; }),
      get('/api/internal/recurrences').catch(function () { return { recurrences: [] }; }),
      get('/api/internal/routine-summary').catch(function () { return null; }),
      get(isOwner ? '/api/owner/internal-users' : '/api/internal/team').catch(function () { return { users: [] }; }),
      get(isOwner ? '/api/owner/companies' : '/api/internal/companies').catch(function () { return { companies: [] }; })
    ]);
    var departments = data[0].departments || [], projects = data[1].projects || [],
        templates = data[2].templates || [], recurrences = data[3].recurrences || [],
        summary = data[4], users = data[5].users || [], companies = data[6].companies || [];
    var userName = function (id) { var u = users.filter(function (x) { return x.id === id; })[0]; return u ? u.name : (id === 'owner' ? 'Proprietário' : '—'); };
    var companyName = function (id) { var c = companies.filter(function (x) { return x.id === id; })[0]; return c ? c.name : '—'; };
    var deptName = function (id) { var d = departments.filter(function (x) { return x.id === id; })[0]; return d ? d.name : '—'; };

    function taskCard(t) {
      return '<div class="kanban-card" draggable="true" data-ops-task="' + esc(t.id) + '"><strong>' + esc(t.title) + '</strong>' +
        '<span class="small">' + esc(opsLabel(OPS_PRIORITY, t.priority)) + ' · ' + esc(userName(t.assignee_id)) + '</span><br>' +
        '<span class="small">' + (t.due_key ? 'Prazo ' + esc(t.due_key.split('-').reverse().join('/')) : 'Sem prazo') +
        (t.is_overdue ? ' · <b class="ops-overdue">Atrasada ' + t.overdue_days + 'd</b>' : '') + '</span>' +
        ((t.tags || []).length ? '<br><span class="small">' + t.tags.map(function (x) { return '#' + esc(x); }).join(' ') + '</span>' : '') + '</div>';
    }
    function taskRow(t) {
      return '<div class="list-item ops-row" data-ops-task="' + esc(t.id) + '"><span><strong>' + esc(t.title) + '</strong><br>' +
        '<span class="small muted">' + esc(deptName(t.department_id)) + ' · ' + esc(companyName(t.company_id)) + ' · ' + esc(userName(t.assignee_id)) +
        (t.is_overdue ? ' · <b class="ops-overdue">Atrasada ' + t.overdue_days + 'd</b>' : '') + '</span></span>' +
        '<span class="small">' + esc(opsLabel(OPS_TASK_STATUS, t.status)) + '<br>' + esc(opsLabel(OPS_PRIORITY, t.priority)) +
        (t.due_key ? '<br>' + esc(t.due_key.split('-').reverse().join('/')) : '') + '</span></div>';
    }
    async function loadTasks() {
      var qs = ['limit=200'];
      Object.keys(opsState.filters).forEach(function (k) { if (opsState.filters[k]) qs.push(k + '=' + encodeURIComponent(opsState.filters[k])); });
      if (opsState.group) qs.push('group_by=' + encodeURIComponent(opsState.group));
      var r = await get('/api/internal/tasks?' + qs.join('&'));
      var box = $('#ops-tasks'); if (!box) return;
      if (r.groups) {
        var names = { cliente: companyName, departamento: deptName, responsavel: userName,
          projeto: function (id) { var p = projects.filter(function (x) { return x.id === id; })[0]; return p ? p.title : 'Sem projeto'; },
          status: function (id) { return opsLabel(OPS_TASK_STATUS, id); } };
        box.innerHTML = Object.keys(r.groups).map(function (k) {
          return '<h3 class="mt">' + esc(k === 'sem_vinculo' ? 'Sem vínculo' : names[opsState.group](k)) + ' (' + r.groups[k].length + ')</h3>' + r.groups[k].map(taskRow).join('');
        }).join('') || emptyState('Sem tarefas', 'Ajuste os filtros ou crie uma tarefa.');
      } else if (opsState.view === 'kanban') {
        box.innerHTML = '<div class="kanban">' + OPS_TASK_STATUS.map(function (st) {
          var col = (r.tasks || []).filter(function (t) { return t.status === st[0]; });
          return '<div class="kanban-col" data-ops-col="' + st[0] + '"><h3>' + esc(st[1]) + ' <span>' + col.length + '</span></h3>' + col.map(taskCard).join('') + '</div>';
        }).join('') + '</div><p class="small muted">Arraste um cartão para mudar o status. Dependências e aprovações são validadas no servidor.</p>';
        $all('[data-ops-task]', box).forEach(function (card) {
          card.addEventListener('dragstart', function (e) { e.dataTransfer.setData('text/plain', card.dataset.opsTask); });
        });
        $all('[data-ops-col]', box).forEach(function (col) {
          col.addEventListener('dragover', function (e) { e.preventDefault(); col.classList.add('drag-over'); });
          col.addEventListener('dragleave', function () { col.classList.remove('drag-over'); });
          col.addEventListener('drop', async function (e) {
            e.preventDefault(); col.classList.remove('drag-over');
            try { await post('/api/internal/tasks/' + encodeURIComponent(e.dataTransfer.getData('text/plain')) + '/status', { status: col.dataset.opsCol }); toast('Status atualizado.'); loadTasks(); }
            catch (err) { showError(err.message); }
          });
        });
      } else if (opsState.view === 'calendario') {
        var byDay = {};
        (r.tasks || []).forEach(function (t) { var k = t.due_key || 'sem-prazo'; (byDay[k] = byDay[k] || []).push(t); });
        box.innerHTML = '<div class="ops-calendar">' + Object.keys(byDay).sort().map(function (k) {
          return '<div class="card"><h3>' + esc(k === 'sem-prazo' ? 'Sem prazo' : k.split('-').reverse().join('/')) + '</h3>' + byDay[k].map(taskRow).join('') + '</div>';
        }).join('') + '</div>' || emptyState('Sem tarefas', '');
      } else {
        box.innerHTML = (r.tasks || []).length ? r.tasks.map(taskRow).join('') : emptyState('Sem tarefas', 'Ajuste os filtros ou crie uma tarefa.');
      }
      $all('[data-ops-task]', box).forEach(function (el) {
        el.addEventListener('click', function () { openOpsTask(el.dataset.opsTask); });
      });
    }
    async function openOpsTask(taskId) {
      var d = await get('/api/internal/tasks/' + encodeURIComponent(taskId));
      var t = d.task;
      openModal('<h3>' + esc(t.title) + '</h3><p class="small muted">' + esc(opsLabel(OPS_TASK_STATUS, t.status)) + ' · ' +
        esc(opsLabel(OPS_PRIORITY, t.priority)) + ' · ' + esc(deptName(t.department_id)) + ' · ' + esc(companyName(t.company_id)) +
        (t.is_overdue ? ' · <b class="ops-overdue">Atrasada</b>' : '') + '</p>' +
        (t.description ? '<p>' + esc(t.description) + '</p>' : '') +
        '<form id="ops-task-edit"><div class="form-row"><label>Status<select name="status">' + opsOptions(OPS_TASK_STATUS, t.status) + '</select></label>' +
        '<label>Prioridade<select name="priority">' + opsOptions(OPS_PRIORITY, t.priority) + '</select></label></div>' +
        '<div class="form-row"><label>Responsável<select name="assignee_id">' + opsOptions(users, t.assignee_id, 'Sem responsável') + '</select></label>' +
        '<label>Prazo<input type="date" name="due_date" value="' + esc(t.due_key || '') + '"></label></div>' +
        '<label>Resultado final<textarea name="result" rows="2">' + esc(t.result || '') + '</textarea></label>' +
        '<label class="check"><input type="checkbox" name="requires_approval"' + (t.requires_approval ? ' checked' : '') + '> Exige aprovação</label>' +
        '<button class="btn btn-gold" type="submit">Guardar</button></form>' +
        (t.status === 'aguardando_aprovacao' ? '<div class="mt"><button class="btn" data-approval="approve">Aprovar</button> <button class="btn" data-approval="request_changes">Solicitar alterações</button> <button class="btn" data-approval="reject">Rejeitar</button></div>' : '') +
        '<h4>Checklist</h4>' + ((d.checklist || []).map(function (i) {
          return '<label class="check"><input type="checkbox" data-check="' + esc(i.id) + '"' + (i.done ? ' checked' : '') + '> ' + esc(i.title) + '</label>';
        }).join('') || '<p class="small muted">Sem itens.</p>') +
        '<form id="ops-check" class="inline-form"><label>Novo item<input name="title" required></label><button class="btn" type="submit">Adicionar</button></form>' +
        '<h4>Subtarefas</h4>' + ((d.subtasks || []).map(taskRow).join('') || '<p class="small muted">Sem subtarefas.</p>') +
        '<form id="ops-subtask" class="inline-form"><label>Nova subtarefa<input name="title" required></label><button class="btn" type="submit">Adicionar</button></form>' +
        '<h4>Dependências</h4>' + ((d.dependencies || []).map(function (x) {
          return '<div class="list-item"><span>Depende de: ' + esc(x.task ? x.task.title : x.depends_on_task_id) + '</span><button class="btn btn-sm" data-dep-del="' + esc(x.id) + '">Remover</button></div>';
        }).join('') || '<p class="small muted">Sem dependências.</p>') +
        '<form id="ops-dep" class="inline-form"><label>ID da tarefa da qual depende<input name="depends_on_task_id" required></label><button class="btn" type="submit">Vincular</button></form>' +
        '<h4>Comentários internos</h4>' + ((d.comments || []).map(function (c) {
          return '<div class="list-item"><span><strong>' + esc(c.author || '') + '</strong><br>' + esc(c.body) + '</span><span class="small muted">' + esc(fmtDateTime(c.created_at)) + '</span></div>';
        }).join('') || '<p class="small muted">Sem comentários.</p>') +
        '<form id="ops-comment" class="inline-form"><label>Comentário<input name="body" required></label><button class="btn" type="submit">Comentar</button></form>' +
        '<h4>Anexos (link)</h4>' + ((d.attachments || []).map(function (a) {
          return '<div class="list-item"><a href="' + esc(a.url || '#') + '" target="_blank" rel="noopener">' + esc(a.name) + '</a></div>';
        }).join('') || '<p class="small muted">Sem anexos.</p>') +
        '<form id="ops-attach" class="inline-form"><label>Nome<input name="name" required></label><label>URL<input name="url" type="url" required placeholder="https://…"></label><button class="btn" type="submit">Anexar</button></form>' +
        '<h4>Histórico</h4>' + ((d.history || []).map(function (h) {
          return '<div class="list-item"><span>' + esc(h.action) + '</span><span class="small muted">' + esc(fmtDateTime(h.created_at)) + '</span></div>';
        }).join('') || '<p class="small muted">Sem histórico.</p>') +
        '<div class="mt"><button class="btn" onclick="document.getElementById(\'modal-backdrop\').remove()">Fechar</button></div>');
      var root = $('#modal-backdrop');
      $('#ops-task-edit').addEventListener('submit', async function (e) {
        e.preventDefault(); var v = formValues(e.target); v.requires_approval = e.target.requires_approval.checked;
        try { await put('/api/internal/tasks/' + encodeURIComponent(taskId), v); toast('Tarefa atualizada.'); closeModal(); loadTasks(); }
        catch (err) { showError(err.message); }
      });
      $all('[data-approval]', root).forEach(function (b) {
        b.addEventListener('click', async function () {
          try { await post('/api/internal/tasks/' + encodeURIComponent(taskId) + '/approval', { action: b.dataset.approval }); toast('Aprovação registada.'); closeModal(); loadTasks(); }
          catch (err) { showError(err.message); }
        });
      });
      $all('[data-check]', root).forEach(function (c) {
        c.addEventListener('change', async function () {
          try { await put('/api/internal/tasks/' + encodeURIComponent(taskId) + '/checklist/' + encodeURIComponent(c.dataset.check), { done: c.checked }); }
          catch (err) { showError(err.message); }
        });
      });
      [['#ops-check', '/checklist'], ['#ops-subtask', '/subtasks'], ['#ops-dep', '/dependencies'],
       ['#ops-comment', '/comments'], ['#ops-attach', '/attachments']].forEach(function (pair) {
        var f = $(pair[0]); if (!f) return;
        f.addEventListener('submit', async function (e) {
          e.preventDefault();
          try { await post('/api/internal/tasks/' + encodeURIComponent(taskId) + pair[1], formValues(f)); toast('Guardado.'); openOpsTask(taskId); }
          catch (err) { showError(err.message); }
        });
      });
      $all('[data-dep-del]', root).forEach(function (b) {
        b.addEventListener('click', async function () {
          try { await del('/api/internal/tasks/' + encodeURIComponent(taskId) + '/dependencies/' + encodeURIComponent(b.dataset.depDel)); openOpsTask(taskId); }
          catch (err) { showError(err.message); }
        });
      });
      $all('[data-ops-task]', root).forEach(function (el) {
        el.addEventListener('click', function () { openOpsTask(el.dataset.opsTask); });
      });
    }

    var tabs = [['tarefas', 'Central de tarefas'], ['projetos', 'Projetos'], ['departamentos', 'Departamentos'], ['modelos', 'Modelos e recorrências']];
    var html = viewHead('Operação WorkLab', 'Departamentos, projetos e central de tarefas. Tarefas internas nunca aparecem ao cliente, mesmo vinculadas a ele.') +
      (summary ? '<div class="grid grid-4">' + statCard('Hoje', summary.today, summary.date) + statCard('Atrasadas', summary.overdue, '') +
        statCard('Aprovações pendentes', summary.pending_approvals, '') + statCard('Follow-ups comerciais', summary.commercial_followups_open, '') + '</div>' : '') +
      '<div class="ops-tabs mt">' + tabs.map(function (t) {
        return '<button class="btn' + (opsState.tab === t[0] ? ' btn-gold' : '') + '" data-ops-tab="' + t[0] + '">' + esc(t[1]) + '</button>';
      }).join(' ') + '</div><div id="ops-body" class="mt"></div>';
    viewEl.innerHTML = html;
    var bodyEl = $('#ops-body');

    function renderTasksTab() {
      bodyEl.innerHTML =
        '<div class="card"><h3>Nova tarefa</h3><form id="ops-new-task">' +
        '<div class="form-row"><label>Título<input name="title" required></label><label>Departamento<select name="department_id">' + opsOptions(departments.filter(function (d) { return d.active !== false; }), '', 'Sem departamento') + '</select></label></div>' +
        '<div class="form-row-3"><label>Projeto<select name="project_id">' + opsOptions(projects.map(function (p) { return { id: p.id, name: p.title }; }), '', 'Sem projeto') + '</select></label>' +
        '<label>Cliente vinculado<select name="company_id">' + opsOptions(companies, '', 'Sem cliente') + '</select></label>' +
        '<label>Responsável<select name="assignee_id">' + opsOptions(users, '', 'Eu / sem responsável') + '</select></label></div>' +
        '<div class="form-row-3"><label>Prioridade<select name="priority">' + opsOptions(OPS_PRIORITY, 'normal') + '</select></label>' +
        '<label>Prazo<input type="date" name="due_date"></label><label>Etiquetas (vírgulas)<input name="tags" placeholder="urgente, cliente"></label></div>' +
        '<label>Descrição<textarea name="description" rows="2"></textarea></label>' +
        '<label class="check"><input type="checkbox" name="requires_approval"> Exige aprovação</label>' +
        '<button class="btn btn-gold" type="submit">Criar tarefa</button></form></div>' +
        '<div class="card mt"><div class="ops-filters">' +
        '<label>Pesquisar<input id="f-q" value="' + esc(opsState.filters.q || '') + '"></label>' +
        '<label>Status<select id="f-status">' + opsOptions(OPS_TASK_STATUS, opsState.filters.status, 'Todos') + '</select></label>' +
        '<label>Prioridade<select id="f-priority">' + opsOptions(OPS_PRIORITY, opsState.filters.priority, 'Todas') + '</select></label>' +
        '<label>Departamento<select id="f-department_id">' + opsOptions(departments, opsState.filters.department_id, 'Todos') + '</select></label>' +
        '<label>Cliente<select id="f-company_id">' + opsOptions(companies, opsState.filters.company_id, 'Todos') + '</select></label>' +
        '<label>Responsável<select id="f-assignee_id">' + opsOptions(users, opsState.filters.assignee_id, 'Todos') + '</select></label>' +
        '<label>Projeto<select id="f-project_id">' + opsOptions(projects.map(function (p) { return { id: p.id, name: p.title }; }), opsState.filters.project_id, 'Todos') + '</select></label>' +
        '<label>Ordenar<select id="f-sort"><option value="due_date">Prazo</option><option value="priority">Prioridade</option><option value="title">Título</option><option value="created_at">Criação</option></select></label>' +
        '<label>Agrupar<select id="f-group"><option value="">Sem agrupamento</option><option value="cliente">Por cliente</option><option value="departamento">Por departamento</option><option value="responsavel">Por responsável</option><option value="projeto">Por projeto</option><option value="status">Por status</option></select></label>' +
        '</div><div class="mt"><button class="btn" data-ops-view="lista">Lista</button> <button class="btn" data-ops-view="kanban">Kanban</button> ' +
        '<button class="btn" data-ops-view="calendario">Calendário</button> <button class="btn" id="ops-mine">Minhas tarefas</button> ' +
        '<button class="btn" id="ops-all">Todas</button> <button class="btn" id="ops-overdue">Atrasadas</button></div></div>' +
        '<div id="ops-tasks" class="mt">' + loadingHtml('A carregar tarefas…') + '</div>';
      $('#ops-new-task').addEventListener('submit', async function (e) {
        e.preventDefault(); var v = formValues(e.target);
        v.tags = v.tags ? v.tags.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [];
        v.requires_approval = e.target.requires_approval.checked;
        Object.keys(v).forEach(function (k) { if (v[k] === '') delete v[k]; });
        try { await post('/api/internal/tasks', v); toast('Tarefa criada.'); loadTasks(); }
        catch (err) { showError(err.message); }
      });
      ['q', 'status', 'priority', 'department_id', 'company_id', 'assignee_id', 'project_id', 'sort'].forEach(function (k) {
        $('#f-' + k).addEventListener('change', function (e) { opsState.filters[k] = e.target.value; loadTasks(); });
      });
      $('#f-group').value = opsState.group;
      $('#f-group').addEventListener('change', function (e) { opsState.group = e.target.value; loadTasks(); });
      $all('[data-ops-view]', bodyEl).forEach(function (b) {
        b.addEventListener('click', function () { opsState.view = b.dataset.opsView; opsState.group = ''; renderTasksTab(); });
      });
      $('#ops-mine').addEventListener('click', function () { opsState.filters.view = 'mine'; loadTasks(); });
      $('#ops-all').addEventListener('click', function () { opsState.filters = {}; opsState.group = ''; renderTasksTab(); });
      $('#ops-overdue').addEventListener('click', function () { opsState.filters.overdue = 'true'; loadTasks(); });
      loadTasks().catch(function (e) { $('#ops-tasks').innerHTML = '<p class="error-text">' + esc(e.message) + '</p>'; });
    }
    function renderProjectsTab() {
      bodyEl.innerHTML =
        '<div class="card"><h3>Novo projeto</h3><form id="ops-new-project">' +
        '<div class="form-row"><label>Nome<input name="title" required></label><label>Departamento<select name="department_id">' + opsOptions(departments.filter(function (d) { return d.active !== false; }), '', 'Sem departamento') + '</select></label></div>' +
        '<div class="form-row-3"><label>Cliente vinculado<select name="company_id">' + opsOptions(companies, '', 'Projeto interno') + '</select></label>' +
        '<label>Responsável<select name="responsible_id">' + opsOptions(users, '', 'Eu / sem responsável') + '</select></label>' +
        '<label>Status<select name="status">' + opsOptions(OPS_PROJECT_STATUS, 'planejado') + '</select></label></div>' +
        '<div class="form-row-3"><label>Prioridade<select name="priority">' + opsOptions(OPS_PRIORITY, 'normal') + '</select></label>' +
        '<label>Início<input type="date" name="start_date"></label><label>Prazo<input type="date" name="due_date"></label></div>' +
        '<label>Objetivo<input name="objective"></label><label>Descrição<textarea name="description" rows="2"></textarea></label>' +
        '<button class="btn btn-gold" type="submit">Criar projeto</button></form></div>' +
        (projects.length ? projects.map(function (p) {
          return '<div class="card mt"><div class="list-item"><span><strong>' + esc(p.title) + '</strong><br><span class="small muted">' +
            esc(opsLabel(OPS_PROJECT_STATUS, p.status)) + ' · ' + esc(deptName(p.department_id)) + ' · ' + esc(companyName(p.company_id)) + ' · ' + esc(userName(p.responsible_id)) + '</span></span>' +
            '<span class="small">' + p.progress_percent + '% (' + p.progress_done + '/' + p.progress_total + ')</span></div>' +
            '<div class="ops-progress"><i style="width:' + p.progress_percent + '%"></i></div>' +
            '<p class="small muted">Progresso: ' + esc(p.progress_criteria || '') + '</p>' +
            '<button class="btn btn-sm" data-project-tasks="' + esc(p.id) + '">Ver tarefas</button> <span id="proj-tasks-' + esc(p.id) + '"></span></div>';
        }).join('') : emptyState('Sem projetos visíveis', 'Crie o primeiro projeto acima.'));
      $('#ops-new-project').addEventListener('submit', async function (e) {
        e.preventDefault(); var v = formValues(e.target);
        Object.keys(v).forEach(function (k) { if (v[k] === '') delete v[k]; });
        try { await post('/api/internal/projects', v); toast('Projeto criado.'); route(); }
        catch (err) { showError(err.message); }
      });
      $all('[data-project-tasks]', bodyEl).forEach(function (b) {
        b.addEventListener('click', async function () {
          var box = document.getElementById('proj-tasks-' + b.dataset.projectTasks);
          try {
            var r = await get('/api/internal/projects/' + encodeURIComponent(b.dataset.projectTasks) + '/tasks');
            box.innerHTML = (r.tasks || []).length ? r.tasks.map(taskRow).join('') : '<p class="small muted">Sem tarefas.</p>';
            $all('[data-ops-task]', box).forEach(function (el) { el.addEventListener('click', function () { openOpsTask(el.dataset.opsTask); }); });
          } catch (err) { showError(err.message); }
        });
      });
    }
    function renderDepartmentsTab() {
      bodyEl.innerHTML =
        (isOwner ? '<div class="card"><h3>Novo departamento</h3><form id="ops-new-dept" class="inline-form">' +
          '<label>Nome<input name="name" required></label><label>Descrição<input name="description"></label>' +
          '<label>Responsável<select name="responsible_id">' + opsOptions(users, '', 'Sem responsável') + '</select></label>' +
          '<button class="btn btn-gold" type="submit">Criar</button></form></div>' : '') +
        '<div class="grid grid-2 mt">' + departments.map(function (d) {
          var ind = d.indicators || {};
          return '<div class="card"><h3>' + esc(d.name) + (d.active === false ? ' <span class="small muted">(desativado)</span>' : '') + '</h3>' +
            '<p class="small muted">' + esc(d.description || '') + '</p>' +
            '<p class="small">Responsável: ' + esc(userName(d.responsible_id)) + '<br>Colaboradores: ' +
            esc((d.members || []).map(function (m) { return m.name; }).join(', ') || '—') + '</p>' +
            '<p class="small">Projetos ' + (ind.projects || 0) + ' · Tarefas abertas ' + (ind.tasks_open || 0) +
            ' · Atrasadas ' + (ind.tasks_overdue || 0) + ' · Concluídas ' + (ind.tasks_completed || 0) + '</p>' +
            (isOwner ? '<button class="btn btn-sm" data-dept-edit="' + esc(d.id) + '">Editar</button> ' +
              '<button class="btn btn-sm" data-dept-archive="' + esc(d.id) + '">Arquivar</button>' : '') + '</div>';
        }).join('') + '</div>';
      if (isOwner) {
        $('#ops-new-dept').addEventListener('submit', async function (e) {
          e.preventDefault(); var v = formValues(e.target); if (!v.responsible_id) delete v.responsible_id;
          try { await post('/api/internal/departments', v); toast('Departamento criado.'); route(); }
          catch (err) { showError(err.message); }
        });
        $all('[data-dept-edit]', bodyEl).forEach(function (b) {
          b.addEventListener('click', function () {
            var d = departments.filter(function (x) { return x.id === b.dataset.deptEdit; })[0];
            openModal('<h3>Editar departamento</h3><form id="dept-edit"><label>Nome<input name="name" value="' + esc(d.name) + '" required></label>' +
              '<label>Descrição<textarea name="description" rows="2">' + esc(d.description || '') + '</textarea></label>' +
              '<label>Responsável<select name="responsible_id">' + opsOptions(users, d.responsible_id, 'Sem responsável') + '</select></label>' +
              '<label>Ordem<input type="number" name="sort_order" value="' + esc(d.sort_order || 0) + '"></label>' +
              '<label class="check"><input type="checkbox" name="active"' + (d.active !== false ? ' checked' : '') + '> Ativo</label>' +
              '<button class="btn btn-gold" type="submit">Guardar</button></form>');
            $('#dept-edit').addEventListener('submit', async function (e) {
              e.preventDefault(); var v = formValues(e.target); v.active = e.target.active.checked; v.sort_order = Number(v.sort_order) || 0;
              try { await put('/api/internal/departments/' + encodeURIComponent(d.id), v); toast('Departamento atualizado.'); closeModal(); route(); }
              catch (err) { showError(err.message); }
            });
          });
        });
        $all('[data-dept-archive]', bodyEl).forEach(function (b) {
          b.addEventListener('click', async function () {
            try { await post('/api/internal/departments/' + encodeURIComponent(b.dataset.deptArchive) + '/archive', {}); toast('Departamento arquivado.'); route(); }
            catch (err) { showError(err.message); }
          });
        });
      }
    }
    function renderTemplatesTab() {
      bodyEl.innerHTML =
        '<h3>Modelos reutilizáveis</h3><p class="small muted">Modelos só criam demandas quando aplicados explicitamente.</p>' +
        (templates.length ? templates.map(function (t) {
          return '<div class="card mt"><strong>' + esc(t.name) + '</strong> <span class="small muted">' + (t.items || []).length + ' tarefas</span>' +
            '<ol class="small">' + (t.items || []).map(function (i) { return '<li>' + esc(i.title || i) + '</li>'; }).join('') + '</ol>' +
            '<form class="inline-form" data-apply-template="' + esc(t.id) + '"><label>Cliente<select name="company_id">' + opsOptions(companies, '', 'Sem cliente') + '</select></label>' +
            '<label>Departamento<select name="department_id">' + opsOptions(departments.filter(function (d) { return d.active !== false; }), t.department_id, 'Sem departamento') + '</select></label>' +
            '<button class="btn btn-gold" type="submit">Aplicar modelo</button></form></div>';
        }).join('') : emptyState('Sem modelos', '')) +
        '<h3 class="mt">Tarefas recorrentes</h3>' +
        '<div class="card"><form id="ops-new-rec"><div class="form-row"><label>Título<input name="title" required placeholder="Ex.: Analisar campanhas dos clientes"></label>' +
        '<label>Frequência<select name="frequency"><option value="daily">Diária</option><option value="weekdays">Dias úteis</option><option value="weekly">Semanal</option><option value="monthly">Mensal</option><option value="custom">Personalizada (intervalo em dias)</option></select></label></div>' +
        '<div class="form-row-3"><label>Intervalo<input type="number" name="interval_count" value="1" min="1"></label>' +
        '<label>Início<input type="date" name="start_date"></label><label>Responsável<select name="assignee_id">' + opsOptions(users, '', 'Eu / sem responsável') + '</select></label></div>' +
        '<div class="form-row"><label>Departamento<select name="department_id">' + opsOptions(departments.filter(function (d) { return d.active !== false; }), '', 'Sem departamento') + '</select></label>' +
        '<label>Cliente<select name="company_id">' + opsOptions(companies, '', 'Sem cliente') + '</select></label></div>' +
        '<button class="btn btn-gold" type="submit">Criar recorrência</button></form>' +
        '<p class="small muted">A geração corre no backend, sem depender do navegador, e não duplica ocorrências após reinício.</p></div>' +
        (recurrences.length ? recurrences.map(function (r) {
          return '<div class="list-item"><span><strong>' + esc(r.title) + '</strong><br><span class="small muted">' + esc(r.frequency) +
            ' · próxima: ' + esc(r.next_run_at || '—') + (r.active === false ? ' · desativada' : '') + '</span></span>' +
            (r.active !== false ? '<button class="btn btn-sm" data-rec-off="' + esc(r.id) + '">Desativar</button>' : '') + '</div>';
        }).join('') : '<p class="small muted">Sem recorrências.</p>');
      $all('[data-apply-template]', bodyEl).forEach(function (f) {
        f.addEventListener('submit', async function (e) {
          e.preventDefault(); var v = formValues(f);
          Object.keys(v).forEach(function (k) { if (v[k] === '') delete v[k]; });
          try { var r = await post('/api/internal/templates/' + encodeURIComponent(f.dataset.applyTemplate) + '/apply', v); toast('Modelo aplicado: ' + r.created + ' tarefas criadas.'); route(); }
          catch (err) { showError(err.message); }
        });
      });
      $('#ops-new-rec').addEventListener('submit', async function (e) {
        e.preventDefault(); var v = formValues(e.target); v.interval_count = Number(v.interval_count) || 1;
        Object.keys(v).forEach(function (k) { if (v[k] === '') delete v[k]; });
        try { await post('/api/internal/recurrences', v); toast('Recorrência criada.'); route(); }
        catch (err) { showError(err.message); }
      });
      $all('[data-rec-off]', bodyEl).forEach(function (b) {
        b.addEventListener('click', async function () {
          try { await del('/api/internal/recurrences/' + encodeURIComponent(b.dataset.recOff)); toast('Recorrência desativada.'); route(); }
          catch (err) { showError(err.message); }
        });
      });
    }
    function renderTab() {
      $all('[data-ops-tab]', viewEl).forEach(function (b) { b.classList.toggle('btn-gold', b.dataset.opsTab === opsState.tab); });
      if (opsState.tab === 'projetos') renderProjectsTab();
      else if (opsState.tab === 'departamentos') renderDepartmentsTab();
      else if (opsState.tab === 'modelos') renderTemplatesTab();
      else renderTasksTab();
    }
    $all('[data-ops-tab]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { opsState.tab = b.dataset.opsTab; renderTab(); });
    });
    renderTab();
  }

  /* ================= Minha Rotina + Notificações (Etapa 01.4) =================
     Página reorganizada (aprovada pelo João): topo com saudação/data e
     botão + Nova tarefa bem visível; só as 3 prioridades do dia em
     destaque; Tarefas de hoje em lista simples (hora/cliente,
     concluir/reabrir); Atrasadas só quando houver; Agenda de hoje por
     hora em coluna ao lado; o resto secundário recolhido em "Ver mais".
     Mesmos endpoints e dados reais da Etapa 01 — sem estruturas novas.
     Todos os cliques são ligados com addEventListener (sem handlers
     inline), para funcionarem no app real publicado. */
  var routineState = { date: null, scope: null, notifFilter: '', moreOpen: false };
  function routineTaskRow(t) {
    var done = t.status === 'concluida';
    var cancelled = t.status === 'cancelada';
    return '<div class="list-item"><span><strong>' + esc(t.title) + '</strong>' +
      (t.reasons && t.reasons.length ? '<br><span class="small" style="color:#8a6d3b">' + esc(t.reasons.join(' · ')) + '</span>' : '') +
      '<br><span class="small muted">' + esc(t.department || 'Sem departamento') + ' · ' + esc(t.company_name || 'Interno') +
      (t.project_title ? ' · ' + esc(t.project_title) : '') + ' · ' + esc(t.assignee_name || 'Sem responsável') +
      (t.due_key ? ' · Prazo ' + esc(t.due_key.split('-').reverse().join('/')) + (t.due_time ? ' ' + esc(t.due_time) : '') : ' · Sem prazo') +
      (t.is_overdue ? ' · <b class="ops-overdue">Atrasada ' + t.overdue_days + 'd</b>' : '') + '</span></span>' +
      '<span class="small">' + esc(t.status_label || t.status) + '<br>' + esc(t.priority) +
      (!cancelled
        ? '<br>' + (done
            ? '<button class="btn btn-sm" data-routine-reopen="' + esc(t.id) + '">Reabrir</button>'
            : '<button class="btn btn-sm" data-routine-done="' + esc(t.id) + '">Concluir</button>') +
          ' <button class="btn btn-sm" data-routine-open="' + esc(t.id) + '">Abrir</button>'
        : '') + '</span></div>';
  }
  /* Linha simples da lista principal: hora · título · cliente, com
     concluir/reabrir e abrir. Sem a densidade da linha completa. */
  function routineSimpleRow(t) {
    var done = t.status === 'concluida';
    var meta = [t.company_name || 'Interno'];
    if (t.department) meta.push(t.department);
    if (t.project_title) meta.push(t.project_title);
    if (t.priority === 'urgente' || t.priority === 'alta') meta.push('Prioridade ' + t.priority);
    if (t.is_overdue) meta.push('Atrasada há ' + t.overdue_days + ' dia(s)');
    return '<div class="routine-row' + (done ? ' is-done' : '') + '">' +
      '<span class="routine-row-time">' + esc(t.due_time || '—') + '</span>' +
      '<span class="routine-row-main"><strong>' + esc(t.title) + '</strong>' +
      '<span class="small muted">' + esc(meta.join(' · ')) + '</span></span>' +
      '<span class="routine-row-actions">' +
      (done
        ? '<button class="btn btn-sm" data-routine-reopen="' + esc(t.id) + '">Reabrir</button>'
        : '<button class="btn btn-sm btn-gold" data-routine-done="' + esc(t.id) + '">Concluir</button>') +
      '<button class="btn btn-sm btn-ghost" data-routine-open="' + esc(t.id) + '">Abrir</button>' +
      '</span></div>';
  }
  function routinePriorityCard(t, i) {
    var meta = [t.company_name || 'Interno'];
    if (t.due_time) meta.push(t.due_time);
    if (t.department) meta.push(t.department);
    return '<div class="routine-priority">' +
      '<span class="routine-priority-num" aria-hidden="true">' + (i + 1) + '</span>' +
      '<span class="routine-row-main"><strong>' + esc(t.title) + '</strong>' +
      '<span class="small muted">' + esc(meta.join(' · ')) + '</span>' +
      (t.reasons && t.reasons.length
        ? '<span class="small routine-priority-why">' + esc(t.reasons.join(' · ')) + '</span>' : '') +
      '</span>' +
      '<span class="routine-row-actions">' +
      '<button class="btn btn-sm btn-gold" data-routine-done="' + esc(t.id) + '">Concluir</button>' +
      '<button class="btn btn-sm btn-ghost" data-routine-open="' + esc(t.id) + '">Abrir</button>' +
      '</span></div>';
  }
  async function renderRoutine(viewEl) {
    var qs = [];
    if (routineState.date) qs.push('date=' + encodeURIComponent(routineState.date));
    if (routineState.scope) qs.push('scope=' + encodeURIComponent(routineState.scope));
    var r = await get('/api/internal/routine' + (qs.length ? '?' + qs.join('&') : ''));
    var notifQs = routineState.notifFilter ? ('?' + routineState.notifFilter) : '';
    var notif = await get('/api/internal/notifications' + notifQs).catch(function () { return { notifications: [], unread: 0 }; });
    updateBellDot(notif.unread || r.unread_notifications || 0);
    var dateBR = r.date.split('-').reverse().join('/');
    var agendaBR = r.agenda_date.split('-').reverse().join('/');
    var longDate = new Date(r.date + 'T12:00:00Z').toLocaleDateString('pt-BR',
      { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
    longDate = longDate.charAt(0).toUpperCase() + longDate.slice(1);
    function section(title, list) {
      return '<div class="card"><h3>' + esc(title) + ' (' + list.length + ')</h3>' +
        (list.length ? list.slice(0, 10).map(routineTaskRow).join('') : '<p class="small muted">Nada aqui.</p>') + '</div>';
    }
    var AGENDA_KIND = { tarefa: 'Tarefa', compromisso: 'Compromisso', followup: 'Follow-up', financeiro: 'Financeiro' };
    function agendaItem(i) {
      var done = i.status === 'concluida' || i.status === 'concluido';
      var meta = [AGENDA_KIND[i.kind] || i.kind];
      if (i.company_name) meta.push(i.company_name);
      if (i.department) meta.push(i.department);
      if (i.project_title) meta.push(i.project_title);
      if (i.assignee_name) meta.push(i.assignee_name);
      if (done) meta.push('Concluída');
      return '<div class="routine-agenda-item' + (done ? ' is-done' : '') + '">' +
        '<span class="routine-row-time">' + esc(i.time || '—') + '</span>' +
        '<span class="routine-row-main"><strong>' + esc(i.title) + '</strong>' +
        '<span class="small muted">' + esc(meta.join(' · ')) + '</span></span></div>';
    }
    var p = r.productivity || {};
    /* Tarefas de hoje: abertas com prazo hoje + concluídas com prazo hoje
       (para dar para reabrir sem sair da página). Concluídas no fim. */
    var todayById = {};
    (r.sections.today || []).forEach(function (t) { todayById[t.id] = t; });
    (r.sections.completed || []).forEach(function (t) {
      if (t.due_key === r.date && !todayById[t.id]) todayById[t.id] = t;
    });
    var todayList = Object.keys(todayById).map(function (k) { return todayById[k]; })
      .sort(function (a, b) {
        var da = a.status === 'concluida' ? 1 : 0, db = b.status === 'concluida' ? 1 : 0;
        if (da !== db) return da - db;
        var ta = a.due_time || '99:99', tb = b.due_time || '99:99';
        if (ta !== tb) return ta < tb ? -1 : 1;
        return String(a.title).localeCompare(String(b.title));
      });
    var todayDone = todayList.filter(function (t) { return t.status === 'concluida'; }).length;
    var topPriorities = (r.priorities || []).slice(0, 3);
    var overdue = r.sections.overdue || [];
    var agendaIsToday = r.agenda_date === r.date;

    var html =
      /* ---- Topo: saudação, data e + Nova tarefa bem visível ---- */
      '<div class="view-head routine-head"><div>' +
      '<p class="view-eyebrow">Worklab · Minha Rotina</p>' +
      '<h1>' + esc(r.greeting) + ', ' + esc(r.user_name) + '</h1>' +
      '<p>' + esc(longDate) + ' · ' + esc(dateBR) +
      (todayList.length ? ' · ' + todayDone + ' de ' + todayList.length + ' tarefa(s) de hoje concluída(s)' : '') +
      '</p></div>' +
      '<div class="actions"><button class="btn btn-gold routine-new-btn" id="routine-new-task" type="button">+ Nova tarefa</button></div></div>' +

      '<div class="routine-layout"><div class="routine-main">' +

      /* ---- Só as 3 prioridades do dia, em destaque ---- */
      '<div class="card routine-priorities"><h3>Prioridades do dia</h3>' +
      (topPriorities.length
        ? topPriorities.map(routinePriorityCard).join('')
        : '<p class="small muted">Nenhuma prioridade pendente. Dia limpo — aproveita para avançar o que está em espera.</p>') +
      '</div>' +

      /* ---- Tarefas de hoje: lista simples com hora/cliente ---- */
      '<div class="card mt"><h3>Tarefas de hoje (' + todayList.length + ')</h3>' +
      (todayList.length
        ? todayList.map(routineSimpleRow).join('')
        : '<p class="small muted">Nenhuma tarefa com prazo para hoje. Usa o botão + Nova tarefa para adicionar.</p>') +
      '</div>' +

      /* ---- Atrasadas: só quando houver ---- */
      (overdue.length
        ? '<div class="card mt routine-overdue-card"><h3>Atrasadas (' + overdue.length + ')</h3>' +
          overdue.slice(0, 10).map(routineSimpleRow).join('') +
          (overdue.length > 10 ? '<p class="small muted">E mais ' + (overdue.length - 10) + ' na Central de Tarefas.</p>' : '') +
          '</div>'
        : '') +
      '</div>' +

      /* ---- Agenda de hoje por hora, em coluna ao lado ---- */
      '<aside class="card routine-agenda"><h3>' +
      (agendaIsToday ? 'Agenda de hoje' : 'Agenda — ' + esc(agendaBR)) + '</h3>' +
      '<div class="ops-tabs routine-agenda-nav">' +
      '<button class="btn btn-sm" data-agenda-nav="-1" type="button">← Anterior</button>' +
      '<button class="btn btn-sm" data-agenda-nav="0" type="button">Hoje</button>' +
      '<button class="btn btn-sm" data-agenda-nav="1" type="button">Seguinte →</button>' +
      '<input type="date" id="routine-agenda-date" value="' + esc(r.agenda_date) + '" aria-label="Data da agenda"></div>' +
      (r.agenda.timed.length
        ? r.agenda.timed.map(agendaItem).join('')
        : '<p class="small muted">Sem atividades com horário' + (agendaIsToday ? ' hoje' : ' neste dia') + '.</p>') +
      (r.agenda.untimed.length
        ? '<h4>Sem horário definido</h4>' + r.agenda.untimed.map(agendaItem).join('')
        : '') +
      '<button class="btn btn-sm btn-outline mt" id="routine-new-appt" type="button">+ Novo compromisso</button>' +
      '</aside></div>' +

      /* ---- Resto secundário, recolhido ---- */
      '<button class="btn btn-ghost btn-block mt routine-more-btn" id="routine-more-toggle" type="button" ' +
      'aria-expanded="' + (routineState.moreOpen ? 'true' : 'false') + '" aria-controls="routine-more">' +
      (routineState.moreOpen ? 'Ver menos ▴' : 'Ver mais ▾') + '</button>' +
      '<div id="routine-more"' + (routineState.moreOpen ? '' : ' hidden') + '>' +
      '<div class="card mt"><h3>Âmbito</h3><div class="ops-tabs">' +
      '<button class="btn btn-sm' + (r.scope === 'mine' ? ' btn-gold' : '') + '" data-routine-scope="mine" type="button">Minhas</button>' +
      (r.can_consolidated ? '<button class="btn btn-sm' + (r.scope === 'all' ? ' btn-gold' : '') + '" data-routine-scope="all" type="button">Toda a operação</button>' : '') +
      '</div><p class="small muted">Sincroniza com a Central de Tarefas — sem lista duplicada. ' +
      'Prioridades por regras determinísticas: atraso, prioridade, prazo e revisão/aprovação. Sem recomendações simuladas.</p></div>' +
      '<div class="grid grid-4 mt">' +
      statCard('Tarefas de hoje', r.counts.today, 'Concluídas hoje: ' + r.counts.completed_today) +
      statCard('Atrasadas', r.counts.overdue, 'Urgentes: ' + r.counts.urgent) +
      statCard('Progresso do dia', p.completion_percent_today + '%', p.completed_today + ' de ' + p.tasks_today + ' com prazo hoje') +
      statCard('Notificações não lidas', notif.unread || 0, 'Em revisão/aprovação: ' + r.counts.review) + '</div>' +
      '<div class="grid grid-2 mt">' +
      section('Amanhã', r.sections.tomorrow) + section('Esta semana', r.sections.week) +
      section('Este mês', r.sections.month) + section('Urgentes', r.sections.urgent) +
      section('Aguardando revisão/aprovação', r.sections.review) + section('Concluídas recentes', r.sections.completed) +
      '</div>' +
      '<div class="grid grid-2 mt"><div class="card"><h3>Próximos compromissos</h3>' +
      (r.appointments.length ? r.appointments.map(function (a) {
        return '<div class="list-item"><span><strong>' + esc(a.title) + '</strong><br><span class="small muted">' +
          esc(a.date.split('-').reverse().join('/')) + (a.time ? ' ' + esc(a.time) : '') + ' · ' + esc(a.department || 'WorkLab') + '</span></span>' +
          '<span class="small">' + esc(a.status) + '</span></div>';
      }).join('') : '<p class="small muted">Nenhum compromisso registado.</p>') + '</div>' +
      '<div class="card"><h3>Follow-ups comerciais autorizados</h3>' +
      (r.followups.length ? r.followups.map(function (f) {
        return '<div class="list-item"><span><strong>' + esc(f.title) + '</strong><br><span class="small muted">' +
          esc(f.company_name || '') + (f.due_key ? ' · ' + esc(f.due_key.split('-').reverse().join('/')) : '') +
          (f.is_overdue ? ' · <b class="ops-overdue">Atrasado</b>' : '') + '</span></span></div>';
      }).join('') : '<p class="small muted">Nenhum follow-up autorizado em aberto.</p>') + '</div></div>' +
      (r.finance_dues ? '<div class="card mt"><h3>Vencimentos financeiros (autorizado)</h3>' +
        (r.finance_dues.length ? r.finance_dues.map(function (e) {
          return '<div class="list-item"><span><strong>' + esc(e.description) + '</strong><br><span class="small muted">' +
            esc(e.company_name || 'WorkLab') + ' · Vence ' + esc(e.due_date.split('-').reverse().join('/')) +
            (e.is_overdue ? ' · <b class="ops-overdue">Vencido</b>' : '') + '</span></span><span>' + money((e.amount_cents || 0) / 100) + '</span></div>';
        }).join('') : '<p class="small muted">Nenhum vencimento em aberto.</p>') + '</div>' : '') +
      '<div class="card mt"><h3>Produtividade</h3><div class="grid grid-4">' +
      statCard('Do dia', p.tasks_today, '') + statCard('Concluídas hoje', p.completed_today, '') +
      statCard('Pendentes', p.pending, '') + statCard('Atrasadas', p.overdue, '') + '</div>' +
      '<h4>Próximas entregas</h4>' + ((p.next_deliveries || []).length ? p.next_deliveries.map(routineTaskRow).join('') : '<p class="small muted">Sem entregas próximas.</p>') + '</div>' +
      (r.consolidated ? '<div class="card mt"><h3>Operação consolidada</h3><p class="small muted">Dados reais da Central de Tarefas.</p>' +
        '<div class="grid grid-4">' + statCard('Abertas', r.consolidated.open_total, '') +
        statCard('Atrasadas', r.consolidated.overdue, '') + statCard('Em revisão', r.consolidated.awaiting_review, '') +
        statCard('Projetos com pendências', r.consolidated.projects_with_pending, '') + '</div>' +
        '<h4>Por departamento</h4>' + Object.keys(r.consolidated.by_department).map(function (k) {
          return '<div class="list-item"><span>' + esc(k) + '</span><strong>' + r.consolidated.by_department[k] + '</strong></div>'; }).join('') +
        '<h4>Por colaborador</h4>' + Object.keys(r.consolidated.by_collaborator).map(function (k) {
          return '<div class="list-item"><span>' + esc(k) + '</span><strong>' + r.consolidated.by_collaborator[k] + '</strong></div>'; }).join('') + '</div>' : '') +
      (r.ai_studio ? '<div class="card mt"><h3>WorkLab AI Studio <span class="ai-badge">' + esc(r.ai_studio.status_label) + '</span></h3>' +
        '<p class="small muted">Relatórios, recomendações, tarefas sugeridas, aprovações pendentes e reuniões dos agentes aparecerão aqui na Etapa 02. ' +
        'Agentes ativos: ' + r.ai_studio.agents_active + '. Nenhum registo fictício é gerado.</p>' +
        '<a class="btn btn-sm btn-outline" href="' + (session.scope === 'owner' ? '#/owner/ai-studio' : '#/interno/ai-studio') + '">Abrir AI Studio</a></div>' : '') +
      '<div class="card mt" id="routine-notifications"><h3>Notificações internas (' + (notif.unread || 0) + ' não lidas)</h3>' +
      '<div class="ops-tabs"><button class="btn btn-sm" data-notif-filter="" type="button">Todas</button> ' +
      '<button class="btn btn-sm" data-notif-filter="unread=true" type="button">Não lidas</button> ' +
      '<button class="btn btn-sm" data-notif-filter="kind=tarefa_atrasada" type="button">Atrasos</button> ' +
      '<button class="btn btn-sm" data-notif-filter="kind=aprovacao_pendente" type="button">Aprovações</button> ' +
      '<button class="btn btn-sm" id="notif-read-all" type="button">Marcar todas como lidas</button></div>' +
      ((notif.notifications || []).length ? notif.notifications.map(function (n) {
        return '<div class="list-item"><span><strong>' + esc(n.title) + '</strong>' +
          (n.body ? '<br><span class="small">' + esc(n.body) + '</span>' : '') +
          '<br><span class="small muted">' + esc(fmtDateTime(n.created_at)) + ' · ' + esc(n.kind) + (n.read_at ? ' · Lida' : ' · Não lida') + '</span></span>' +
          '<span>' + (n.task_id ? '<button class="btn btn-sm" data-routine-open="' + esc(n.task_id) + '" type="button">Abrir tarefa</button> ' : '') +
          (!n.read_at ? '<button class="btn btn-sm" data-notif-read="' + esc(n.id) + '" type="button">Marcar lida</button>' : '') + '</span></div>';
      }).join('') : '<p class="small muted">Nenhuma notificação.</p>') +
      '<p class="small muted">' + esc(r.temporal_alerts_note || '') + '</p></div>' +
      '</div>';
    viewEl.innerHTML = html;

    /* ---- Cliques: todos ligados aqui, sem handlers inline ---- */
    function bindTaskStatus(selector, status, message) {
      $all(selector, viewEl).forEach(function (b) {
        b.addEventListener('click', async function () {
          b.disabled = true;
          try {
            var id = b.dataset.routineDone || b.dataset.routineReopen;
            await post('/api/internal/tasks/' + encodeURIComponent(id) + '/status', { status: status });
            toast(message); route();
          } catch (err) { b.disabled = false; showError(err.message); }
        });
      });
    }
    bindTaskStatus('[data-routine-done]', 'concluida', 'Tarefa concluída.');
    bindTaskStatus('[data-routine-reopen]', 'pendente', 'Tarefa reaberta.');

    var moreBtn = $('#routine-more-toggle', viewEl);
    if (moreBtn) moreBtn.addEventListener('click', function () {
      routineState.moreOpen = !routineState.moreOpen;
      var box = $('#routine-more', viewEl);
      if (box) box.hidden = !routineState.moreOpen;
      moreBtn.setAttribute('aria-expanded', routineState.moreOpen ? 'true' : 'false');
      moreBtn.textContent = routineState.moreOpen ? 'Ver menos ▴' : 'Ver mais ▾';
    });

    var newTaskBtn = $('#routine-new-task', viewEl);
    if (newTaskBtn) newTaskBtn.addEventListener('click', function () {
      openModal('<div class="modal-head"><h2>Nova tarefa</h2>' +
        '<button class="btn btn-ghost btn-sm" id="routine-modal-close" type="button">Fechar</button></div>' +
        '<form id="routine-quick" class="mt">' +
        '<label>Título<input name="title" required placeholder="Nova tarefa da rotina" autocomplete="off"></label>' +
        '<div class="form-row-3">' +
        '<label>Prazo<input type="date" name="due_date" value="' + esc(r.date) + '"></label>' +
        '<label>Horário<input type="time" name="due_time"></label>' +
        '<label>Prioridade<select name="priority"><option value="normal">Normal</option><option value="alta">Alta</option><option value="urgente">Urgente</option><option value="baixa">Baixa</option></select></label></div>' +
        '<button class="btn btn-gold btn-block" type="submit">Criar tarefa</button>' +
        '<p class="small muted mt">Entra na Central de Tarefas e aparece aqui na Minha Rotina.</p></form>');
      var closeBtn = $('#routine-modal-close');
      if (closeBtn) closeBtn.addEventListener('click', closeModal);
      var titleInput = $('#routine-quick input[name="title"]');
      if (titleInput) titleInput.focus();
      $('#routine-quick').addEventListener('submit', async function (e) {
        e.preventDefault();
        try {
          await post('/api/internal/tasks', formValues(e.target));
          closeModal(); toast('Tarefa criada na Central de Tarefas.'); route();
        } catch (err) { showError(err.message); }
      });
    });

    var newApptBtn = $('#routine-new-appt', viewEl);
    if (newApptBtn) newApptBtn.addEventListener('click', function () {
      openModal('<div class="modal-head"><h2>Novo compromisso</h2>' +
        '<button class="btn btn-ghost btn-sm" id="routine-modal-close" type="button">Fechar</button></div>' +
        '<form id="routine-appt" class="mt">' +
        '<label>Título<input name="title" required autocomplete="off"></label>' +
        '<div class="form-row-3">' +
        '<label>Data<input type="date" name="date" value="' + esc(r.agenda_date) + '" required></label>' +
        '<label>Horário<input type="time" name="time"></label></div>' +
        '<button class="btn btn-gold btn-block" type="submit">Registar compromisso</button></form>');
      var closeBtn = $('#routine-modal-close');
      if (closeBtn) closeBtn.addEventListener('click', closeModal);
      var titleInput = $('#routine-appt input[name="title"]');
      if (titleInput) titleInput.focus();
      $('#routine-appt').addEventListener('submit', async function (e) {
        e.preventDefault();
        try {
          await post('/api/internal/appointments', formValues(e.target));
          closeModal(); toast('Compromisso registado.'); route();
        } catch (err) { showError(err.message); }
      });
    });

    $all('[data-routine-scope]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { routineState.scope = b.dataset.routineScope; route(); });
    });
    $all('[data-agenda-nav]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () {
        var base = b.dataset.agendaNav === '0' ? r.date : r.agenda_date;
        var d = new Date(base + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + Number(b.dataset.agendaNav));
        routineState.date = d.toISOString().slice(0, 10); route();
      });
    });
    var dateInput = $('#routine-agenda-date', viewEl);
    if (dateInput) dateInput.addEventListener('change', function () { routineState.date = dateInput.value; route(); });
    $all('[data-routine-open]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try {
          var d = await get('/api/internal/tasks/' + encodeURIComponent(b.dataset.routineOpen));
          var t = d.task;
          openModal('<div class="modal-head"><h2>' + esc(t.title) + '</h2>' +
            '<button class="btn btn-ghost btn-sm" id="routine-modal-close" type="button">Fechar</button></div>' +
            '<p class="small muted">' + esc(t.status_label || t.status) + ' · ' + esc(t.priority) +
            (t.due_key ? ' · Prazo ' + esc(t.due_key.split('-').reverse().join('/')) : '') + '</p>' +
            (t.description ? '<p>' + esc(t.description) + '</p>' : '') +
            '<form id="routine-task-status"><label>Status<select name="status">' +
            [['pendente', 'Pendente'], ['planejada', 'Planejada'], ['em_andamento', 'Em andamento'], ['aguardando_informacoes', 'Aguardando informações'],
             ['aguardando_execucao_humana', 'Aguardando execução humana'], ['em_revisao', 'Em revisão'], ['aguardando_aprovacao', 'Aguardando aprovação'],
             ['aprovada', 'Aprovada'], ['concluida', 'Concluída'], ['cancelada', 'Cancelada']]
              .map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === t.status ? ' selected' : '') + '>' + o[1] + '</option>'; }).join('') +
            '</select></label><button class="btn btn-gold" type="submit">Atualizar status</button></form>' +
            '<p class="small muted mt">Detalhes completos (checklist, comentários, anexos) na Operação → Central de Tarefas.</p>');
          var closeBtn = $('#routine-modal-close');
          if (closeBtn) closeBtn.addEventListener('click', closeModal);
          $('#routine-task-status').addEventListener('submit', async function (e) {
            e.preventDefault();
            try { await post('/api/internal/tasks/' + encodeURIComponent(t.id) + '/status', formValues(e.target)); toast('Status atualizado.'); closeModal(); route(); }
            catch (err) { showError(err.message); }
          });
        } catch (err) { showError(err.message); }
      });
    });
    $all('[data-notif-filter]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { routineState.notifFilter = b.dataset.notifFilter; routineState.moreOpen = true; route(); });
    });
    $all('[data-notif-read]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await post('/api/internal/notifications/' + encodeURIComponent(b.dataset.notifRead) + '/read', {}); routineState.moreOpen = true; route(); }
        catch (err) { showError(err.message); }
      });
    });
    var readAll = $('#notif-read-all', viewEl);
    if (readAll) readAll.addEventListener('click', async function () {
      try { await post('/api/internal/notifications/read-all', {}); toast('Notificações marcadas como lidas.'); routineState.moreOpen = true; route(); }
      catch (err) { showError(err.message); }
    });
  }

  async function renderInternalFinance(viewEl) {
    var r = await get('/api/internal/finance');
    var rows = r.finance_entries || [];
    viewEl.innerHTML = viewHead('Financeiro', 'Apenas lançamentos de clientes vinculados.') +
      (rows.length ? rows.map(function (f) { return '<div class="list-item"><span>' + esc(f.description) + '</span><strong>' + money((f.amount_cents || 0) / 100) + '</strong></div>'; }).join('') : emptyState('Sem lançamentos visíveis', ''));
  }
  async function renderInternalContracts(viewEl) {
    var r = await get('/api/internal/contracts');
    var rows = r.contracts || [];
    viewEl.innerHTML = viewHead('Contratos', 'Apenas contratos de clientes vinculados.') +
      (rows.length ? rows.map(function (c) { return '<div class="list-item"><span>' + esc(c.title || 'Contrato') + '</span><strong>' + money((c.value_cents || 0) / 100) + '</strong></div>'; }).join('') : emptyState('Sem contratos visíveis', ''));
  }
  async function renderInternalReports(viewEl) {
    var r = await get('/api/internal/reports');
    viewEl.innerHTML = viewHead('Relatórios', 'Resumo dos clientes vinculados.') +
      '<div class="grid grid-2">' + statCard('Clientes vinculados', r.companies, '') + statCard('Leads', r.leads, '') + '</div>';
  }
  var aiState = { section: 'visao-geral', q: '', department: '' };
  async function renderInternalAi(viewEl) {
    var r = await get('/api/internal/ai-studio');
    var agentsR = await get('/api/internal/ai-studio/agents?limit=50' +
      (aiState.q ? '&q=' + encodeURIComponent(aiState.q) : '') +
      (aiState.department ? '&department=' + encodeURIComponent(aiState.department) : ''));
    var agents = agentsR.agents || [];
    var departments = [];
    agents.forEach(function (a) { if (departments.indexOf(a.department) < 0) departments.push(a.department); });
    function badge(status, label) { return '<span class="ai-badge ai-' + esc(status) + '">' + esc(label) + '</span>'; }
    function agentCard(a) {
      return '<div class="card ai-agent"><div class="ai-agent-head"><strong>' + esc(a.name) + '</strong>' +
        badge('desativado', 'Desativado') + '</div>' +
        '<p class="small muted">' + esc(a.specialty) + ' · ' + esc(a.department) +
        (a.first_team ? ' · <b>Primeira equipa (Etapa 02)</b>' : '') + '</p>' +
        '<p class="small">' + esc(a.description) + '</p>' +
        '<p class="small muted">Autonomia prevista: ' + esc(a.autonomy_level) + '</p>' +
        '<button class="btn btn-sm btn-outline" data-ai-agent="' + esc(a.slug) + '">Ver perfil</button></div>';
    }
    var tabs = r.sections.map(function (sec) {
      return '<button class="btn btn-sm' + (aiState.section === sec.key ? ' btn-gold' : '') +
        '" data-ai-section="' + esc(sec.key) + '">' + esc(sec.label) + '</button>';
    }).join(' ');
    var body = '';
    if (aiState.section === 'visao-geral') {
      body = '<div class="grid grid-4">' +
        statCard('Agentes planeados', r.agents_total, '13 especialistas do planeamento original') +
        statCard('Agentes ativos', r.agents_active, 'Nenhum — ativação na Etapa 02') +
        statCard('Aguardando configuração', r.agents_awaiting_configuration, 'Todos desativados nesta etapa') +
        statCard('Orçamento de referência', money(r.budget.monthly_reference_brl) + '/mês', 'Gasto: R$ 0,00 · sem provedor ligado') +
        '</div><div class="card mt"><h3>Primeira equipa (Etapa 02)</h3><p>' + esc(r.first_team.join(' · ')) + '</p>' +
        '<p class="small muted">Provedor preferido: ' + esc(r.provider.preferred) + ' (não configurado; arquitetura independente de provedor). ' +
        esc(r.provider.note) + '</p><h4>Regras de autonomia</h4>' +
        r.autonomy_rules.map(function (x) { return '<div class="list-item"><span>' + esc(x) + '</span></div>'; }).join('') + '</div>' +
        '<div class="grid grid-3 mt">' + r.sections.map(function (sec) {
          return '<div class="card"><strong>' + esc(sec.label) + '</strong> ' + badge(sec.status, sec.status_label) +
            '<p class="small muted">' + esc(sec.description) + '</p></div>'; }).join('') + '</div>';
    } else if (aiState.section === 'agentes') {
      body = '<div class="card"><form id="ai-agent-filter" class="inline-form">' +
        '<label>Pesquisar<input name="q" value="' + esc(aiState.q) + '" placeholder="Nome, especialidade…"></label>' +
        '<label>Departamento<select name="department"><option value="">Todos</option>' +
        departments.map(function (d) { return '<option' + (d === aiState.department ? ' selected' : '') + '>' + esc(d) + '</option>'; }).join('') +
        '</select></label><button class="btn" type="submit">Filtrar</button></form>' +
        '<p class="small muted">' + agents.length + ' agente(s) · todos desativados/aguardando configuração. Nenhum está a trabalhar ou a executar tarefas.</p></div>' +
        '<div class="grid grid-3 mt">' + agents.map(agentCard).join('') + '</div>';
    } else {
      var sec = r.sections.filter(function (x) { return x.key === aiState.section; })[0] || r.sections[0];
      body = '<div class="card"><h3>' + esc(sec.label) + ' ' + badge(sec.status, sec.status_label) + '</h3>' +
        '<p>' + esc(sec.description) + '</p>' +
        '<p class="small muted">Sem registos nesta etapa — nada é simulado. Esta área é ativada na Etapa 02, com aprovação do proprietário.</p></div>';
    }
    viewEl.innerHTML = viewHead('WorkLab AI Studio', 'Central de inteligência da WorkLab — fundação (Etapa 01.5), dentro do mesmo WorkHub.') +
      '<div class="card"><p>' + esc(r.message) + '</p><div class="ops-tabs">' + tabs + '</div></div>' +
      '<div class="mt">' + body + '</div>';
    $all('[data-ai-section]', viewEl).forEach(function (b) {
      b.addEventListener('click', function () { aiState.section = b.dataset.aiSection; route(); });
    });
    var filter = $('#ai-agent-filter', viewEl);
    if (filter) filter.addEventListener('submit', function (e) {
      e.preventDefault(); var v = formValues(e.target);
      aiState.q = v.q || ''; aiState.department = v.department || ''; route();
    });
    $all('[data-ai-agent]', viewEl).forEach(function (b) {
      b.addEventListener('click', async function () {
        try {
          var d = await get('/api/internal/ai-studio/agents/' + encodeURIComponent(b.dataset.aiAgent));
          var a = d.agent, pr = a.profile || {};
          openModal('<h3>' + esc(a.name) + '</h3><p class="small muted">' + esc(a.specialty) + ' · ' + esc(a.department) +
            ' · ' + esc(a.status_label) + '</p><p>' + esc(a.description) + '</p>' +
            '<h4>Responsabilidades</h4>' + a.responsibilities.map(function (x) { return '<div class="list-item"><span>' + esc(x) + '</span></div>'; }).join('') +
            '<p class="small"><b>Autonomia prevista:</b> ' + esc(a.autonomy_level) + '</p>' +
            '<p class="small"><b>Permissões previstas:</b> ' + esc(a.planned_permissions.join(', ') || '—') + '</p>' +
            '<p class="small"><b>Integrações necessárias:</b> ' + esc(a.required_integrations.join(' · ')) + '</p>' +
            '<p class="small muted">Instruções, personalidade, ferramentas, fontes, tarefas, execuções, recomendações, aprovações, tokens (' +
            (pr.tokens_used || 0) + ') e custos (' + money((pr.cost_cents || 0) / 100) + '): ' + esc(pr.note || '') + '</p>');
        } catch (err) { showError(err.message); }
      });
    });
  }

  /* ---------- Arranque / login ---------- */
  function bindLogin() {
    $all('.login-tab').forEach(function (tab) {
      tab.addEventListener('click', function () {
        $all('.login-tab').forEach(function (t) { t.classList.remove('active'); });
        tab.classList.add('active');
        $('#form-login-client').hidden = tab.dataset.tab !== 'client';
        $('#form-login-owner').hidden = tab.dataset.tab !== 'owner';
        var fi = $('#form-login-internal'); if (fi) fi.hidden = tab.dataset.tab !== 'internal';
        $('#login-error').hidden = true;
      });
    });
    $('#form-login-client').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target); var err = $('#login-error');
      try {
        var r = await post('/api/auth/client', { email: v.email, code: v.code });
        saveToken(r.token, r.scope || 'client', r.company || null);
        showShell();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
    $('#form-login-owner').addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target); var err = $('#login-error');
      try {
        var r = await post('/api/auth/owner', { pin: v.pin });
        saveToken(r.token, r.scope || 'owner', null);
        showShell();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
    var formInternal = $('#form-login-internal');
    if (formInternal) formInternal.addEventListener('submit', async function (e) {
      e.preventDefault();
      var v = formValues(e.target); var err = $('#login-error');
      try {
        var r = await post('/api/auth/internal', { email: v.email, password: v.password });
        saveToken(r.token, r.scope || 'internal', null, r.user || null);
        location.hash = '#/interno';
        showShell();
      } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    });
    $('#btn-logout').addEventListener('click', logout);
    var backBtn = $('#btn-back-owner');
    if (backBtn) backBtn.addEventListener('click', backToOwner);
    bindTopbar();
    $('#sidebar-backdrop').addEventListener('click', closeSidebarMobile);
    window.addEventListener('hashchange', route);
    // Navegação robusta: os links do menu são âncoras normais e o hashchange
    // trata da rota, mas se o clique for na aba já ativa (mesmo hash, sem
    // hashchange) ou o hashchange não disparar (janela embebida), a rota
    // corre na mesma por aqui. O guarda lastRoutedHash evita render duplo.
    document.addEventListener('click', function (e) {
      if (!session.token) return;
      var t = e.target;
      var a = (t && t.closest) ? t.closest('a[href^="#/"]') : null;
      if (!a) return;
      var h = a.getAttribute('href');
      if ((location.hash || '') === h) { e.preventDefault(); route(); return; }
      setTimeout(function () {
        if (session.token && (location.hash || '') === h && lastRoutedHash !== h) route();
      }, 200);
    });
  }

  async function init() {
    bindLogin();
    // Verificação de disponibilidade (não bloqueia o login se falhar: mostra o erro no ecrã de login)
    try { await get('/health'); } catch (e) {
      var err = $('#login-error');
      err.textContent = 'O servidor não está acessível neste momento (' + e.message + '). O início de sessão pode falhar.';
      err.hidden = false;
    }
    if (loadStoredSession()) {
      var ok = await checkMe();
      if (ok) { showShell(); return; }
      clearSession();
    }
    showLogin();
  }
  document.addEventListener('DOMContentLoaded', init);
})();

