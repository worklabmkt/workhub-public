WorkHub público — Backend
Backend standalone do WorkHub CRM (versão pública para venda a clientes).
Node.js puro (http embutido), sem framework. Única dependência: pg.
Serve os arquivos estáticos de ./public (frontend) e toda a API.
Não publicar nada sem revisão. Não tocar no artefato do Muse (slug workhub-crm)
nem em dados reais de clientes. Os dados aqui são só demo, claramente fictícios.
Variáveis de ambiente
Variável
Obrigatória
Padrão
Descrição
PORT
não
3000
Porta do servidor (o Railway define automaticamente)
DATABASE_URL
sim, em produção
—
URL do Postgres. Sem ela, usa arquivo JSON local ./data/workhub-data.json — apenas desenvolvimento
OWNER_PIN
sim (1ª vez)
—
PIN inicial do dono; guardado com hash na primeira inicialização, se ainda não existir dono. Nunca é registado em log
WEBHOOK_SECRET
sim (p/ webhook)
—
Segredo do POST /webhook/lead. Sem ele, o webhook responde 503
SESSION_SECRET
recomendado
valor dev
Segredo de sessão (defina um valor longo e aleatório em produção)
SEED_DEMO
não
true
true cria as 3 empresas demo quando o banco está vazio; false não cria nada
META_APP_ID
sim (p/ OAuth)
—
ID da app do Meta (Meta for Developers). Sem ele, o botão "Conectar com o Facebook" não aparece
META_APP_SECRET
sim (p/ OAuth)
—
Segredo da app do Meta. Nunca no GitHub nem no chat
META_TOKEN_KEY
recomendado
derivada de SESSION_SECRET
64 caracteres hex para encriptar os tokens do Facebook (AES-256-GCM)
BASE_URL
sim (p/ OAuth)
—
URL pública do WorkHub, ex.: https://workhubcrm.com.br (sem barra no fim)
META_REDIRECT_URI
não
BASE_URL + /api/crm/meta/oauth/callback
Tem de ser exatamente o URI registado no Facebook Login
META_WEBHOOK_VERIFY_TOKEN
sim (p/ leads em tempo real)
—
Segredo de verificação do webhook leadgen (o mesmo no Meta for Developers)
Copie .env.example para .env em desenvolvimento local.
Ligação OAuth com o Facebook (aba Meta Ads)
O cliente clica em Conectar com o Facebook, faz login no Facebook e
aprova as permissões; depois escolhe a conta de anúncios, a Página e o
formulário. O token fica encriptado no servidor (AES-256-GCM) e nunca
é devolvido ao frontend. A ligação manual continua como alternativa.
Endpoints (cliente autenticado, salvo indicação):
POST /api/crm/meta/oauth/start → devolve a URL do Facebook.
GET /api/crm/meta/oauth/callback (público) → troca o code por token
  de longa duração, guarda-o encriptado e volta para #/crm/meta.
GET /api/crm/meta/oauth/status → ligado? nome do Facebook? validade?
POST /api/crm/meta/oauth/disconnect → apaga os tokens.
GET /api/crm/meta/oauth/accounts → contas de anúncios + Páginas.
GET /api/crm/meta/oauth/forms?page_id=... → formulários de leads.
POST /api/crm/meta/oauth/select → guarda conta + Página + formulário
  e inscreve a Página no webhook leadgen (melhor esforço).
GET /api/crm/meta/insights → relatório (gasto, alcance, impressões,
  cliques, CTR, CPM, leads, custo por lead); cache de 60 s no servidor.
POST /api/crm/meta/sync → atualiza insights + puxa leads do formulário.
GET/POST /webhooks/meta → webhook leadgen do Meta (leads em tempo
  real; verificação com META_WEBHOOK_VERIFY_TOKEN).
"Tempo real": os leads chegam em tempo real pelo webhook leadgen
(segundos, depois de aprovado o App Review e subscrita a Página). Os
dados de anúncios (gasto, alcance, impressões) têm atraso próprio do
Meta (minutos); o relatório atualiza sozinho a cada 60 s e tem o botão
"Atualizar agora". O passo a passo da app no Meta for Developers está no
README.md, secção "Ligar o Meta (OAuth com o Facebook)".
Como correr localmente
npm install
cp .env.example .env   # ajuste OWNER_PIN e WEBHOOK_SECRET
node server.js          # ou: npm start
curl http://localhost:3000/health   # {"ok":true}
Sem DATABASE_URL, os dados ficam em ./data/workhub-data.json (ignorado pelo git).
Em produção no Railway, configure DATABASE_URL (Postgres do Railway) e as
demais variáveis no painel — o modo JSON não deve ser usado em produção.
Deploy (Railway + GitHub)
Suba esta pasta para um repositório GitHub (ainda não criado).
No Railway, crie um projeto a partir desse repositório e adicione o Postgres.
Configure as variáveis de ambiente (DATABASE_URL vem do Postgres do Railway).
O railway.json já define node server.js como comando de arranque.
Acesso demo (só quando o banco está vazio e SEED_DEMO != "false")
Login de cliente: POST /api/auth/client com { "email", "code" }.
Empresa demo
Email
Código
Horizonte Imóveis — Demo
demo@worklab.com.br
demo1234
Patas & Pelos Pet Shop — Demo
petshop@demo.worklab.com.br
petshop1234
Rota Livre Viagens — Demo
turismo@demo.worklab.com.br
turismo1234
Login do dono: POST /api/auth/owner com { "pin": "<OWNER_PIN>" }.
Todos os tokens vão no header Authorization: Bearer <token> (válidos por 30 dias).
API (tudo JSON)
Públicas: GET /health, POST /webhook/lead (exige x-webhook-secret ou ?secret=),
POST /api/auth/client, POST /api/auth/owner. O resto exige Bearer <token>.
Auth: GET /api/auth/me, POST /api/auth/logout
Dono (/api/owner/*, só scope owner):
GET/POST /api/owner/companies, GET/PUT/DELETE /api/owner/companies/:id,
POST /api/owner/companies/:id/access, GET /api/owner/overview,
GET/POST /api/owner/finance, GET/POST /api/owner/contracts, GET /api/owner/audit
Cliente (/api/crm/*, sempre filtrado pela empresa da sessão):
GET /api/crm/dashboard, GET/PUT /api/crm/company
GET/POST /api/crm/leads, GET/PUT/DELETE /api/crm/leads/:id, POST /api/crm/leads/:id/stage
GET/POST /api/crm/followups, POST /api/crm/followups/:id/done
GET/POST /api/crm/team
GET/POST /api/crm/custom-fields, DELETE /api/crm/custom-fields/:id
GET/PUT /api/crm/meta, GET/POST /api/crm/meta/campaigns, POST /api/crm/meta/import, GET /api/crm/meta/sync-log
GET /api/crm/reports?campaign=&from=&to= — valores calculados; sem dados devolve null (nunca inventa valores)
GET/POST /api/crm/whatsapp/conversations, GET/POST /api/crm/whatsapp/conversations/:id/messages, GET/POST/DELETE /api/crm/whatsapp/quick-replies, GET/PUT /api/crm/whatsapp/settings
GET/POST /api/crm/projects, GET/POST /api/crm/projects/:id/tasks, POST /api/crm/projects/:id/tasks/:taskId/status, POST /api/crm/projects/:id/apply-template (trafego|social|landing|audiovisual)
GET/POST /api/crm/internal-members
Webhook de leads: POST /webhook/lead — corpo { company_id, meta_lead_id, fields: { full_name, phone_number, email, company_name, ... }, campaign, adset, ad, lead_date, campaign_id, campaign_name }. Dedupe por meta_lead_id, telefone (sem DDI 55) e email, dentro da empresa. Empresas suspensas/fechadas não recebem leads.
Limites intencionais (não inventar funcionalidades)
WhatsApp é só inbox/histórico/respostas rápidas/link wa.me — sem envio oficial.
Sem Google Ads, sem gateway de pagamento.
O cliente só vê a própria empresa; o dono vê todas.
