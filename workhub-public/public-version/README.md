WorkHub público — versão para publicar em workhubcrm.com.br
Versão standalone do WorkHub CRM, pronta para publicar no domínio
workhubcrm.com.br (registado por 1 ano, até 10 dez 2027) via GitHub + Railway.
Nada aqui foi publicado. Não foi criado nenhum repositório GitHub, não foi
alterado o WorkHub do Muse (artifact workhub-crm) nem nenhum dado real de
cliente. Isto é só o código preparado, no workspace, à espera dos passos
manuais abaixo.
O que está dentro
public-version/
├── server.js            # backend (Node.js puro, sem framework) + API
├── db.js                # Postgres (Railway) ou ficheiro JSON local (só dev)
├── package.json         # única dependência: pg
├── railway.json         # arranque: node server.js
├── .env.example         # variáveis de ambiente (copiar para .env em dev)
├── .gitignore
├── README.md            # este ficheiro — passo a passo
├── README-BACKEND.md    # detalhe da API e das variáveis
└── public/
    ├── index.html       # ecrã de login (cliente / Worklab)
    ├── styles.css       # identidade Worklab, barra lateral esquerda
    └── app.js           # toda a aplicação (vanilla JS, sem framework/CDN)
Pronto e testado localmente: login separado (cliente: email + código de
acesso, sem senha; dono: PIN), isolamento total por empresa no servidor
(um cliente que peça dados de outra empresa recebe 403), empresas,
dashboard, funil Kanban de 7 etapas (Novo, Em atendimento, Qualificado,
Proposta enviada, Em negociação, Venda realizada, Perdido), leads,
follow-ups, equipa, campos personalizados por empresa, Meta Ads (ligação
conta/Página/formulário, campanhas, importação CSV, registo de
sincronizações), Relatórios por campanha (valores em falta mostram "—",
nunca inventados), WhatsApp (caixa de entrada, histórico, respostas rápidas,
botão wa.me — sem envio oficial dentro do CRM), Projetos internos
(Etapa 09, com modelos de onboarding tráfego/social/landing/audiovisual),
financeiro e contratos do lado Worklab, auditoria, e webhook público
POST /webhook/lead para receber leads do Meta diretamente (com segredo e
deduplicação por ID do Meta, telefone e email).
Teste de integração feito em 10 dez 2026 (modo JSON local):
/health OK; página, CSS e JS servidos (200); login demo
demo@worklab.com.br / demo1234 OK com 9 leads; webhook com segredo
válido → 201 e lead criado; repetição do mesmo meta_lead_id →
duplicado:true; segredo errado → 401. Servidor de teste parado e dados
de teste apagados depois.
Passo a passo — do código ao link público
Passo 1 — Criar o repositório no GitHub
Vai a https://github.com/new e cria um repositório público ou privado
   com o nome workhub-public (o nome é livre; se for privado, o Railway
   continua a conseguir ler, desde que a conta GitHub esteja ligada).
No teu computador, dentro da pasta public-version/, corre:
   git init
   git add .
   git commit -m "WorkHub público — primeira versão"
   git branch -M main
   git remote add origin https://github.com/worklabmkt/workhub-public.git
   git push -u origin main
   Substitui worklabmkt pelo dono certo do repositório, se for outro.
   Nunca subas um ficheiro .env com segredos — o .gitignore já o
   exclui, tal como data/ e node_modules/.
Passo 2 — Criar o projeto no Railway
Abre https://railway.app/ e entra com o GitHub.
New Project → Deploy from GitHub repo → escolhe workhub-public.
Dentro do projeto, New → Database → Add PostgreSQL. O Railway cria a
   base de dados e a variável DATABASE_URL — **não escrevas esta variável
   à mão**, ela vem do Postgres do Railway.
Espera o primeiro deploy terminar. Se falhar, vê os logs do serviço
   (Deployments → View Logs) antes de mudar qualquer coisa.
Passo 3 — Variáveis de ambiente (Railway → serviço → Variables)
Define estas variáveis antes de abrir o sistema pela primeira vez:
Variável
Valor
OWNER_PIN
Um PIN só teu, para o lado Worklab. Ex.: um código de 4–6 dígitos que só tu saibas. Na primeira arranque, fica guardado com hash.
WEBHOOK_SECRET
Gera um segredo novo e longo (ex.: 32 caracteres aleatórios). É o segredo do POST /webhook/lead. Não reutilizes o segredo do recetor antigo sem confirmar — esse ficou por confirmar no Railway.
SESSION_SECRET
Um segredo longo e aleatório qualquer (só para sessões).
SEED_DEMO
false em produção, para não criar as empresas demo no sistema real. As demos servem para testar em local; em produção as empresas são criadas por ti.
Não definas DATABASE_URL à mão (vem do Postgres) nem PORT (o Railway define).
Depois de guardar as variáveis, faz Redeploy do serviço.
Passo 4 — Ligar o domínio workhubcrm.com.br
No Railway, no serviço do WorkHub: **Settings → Networking → Custom
   Domain** (ou "Add Domain") → escreve workhubcrm.com.br e confirma.
   O Railway mostra o destino DNS (um endereço CNAME, ex.:
   xxx.up.railway.app).
No Registro.br, abre o domínio workhubcrm.com.br → gestão de DNS →
   cria um registo CNAME para o domínio (ou @) a apontar para o
   endereço que o Railway deu. Guarda.
Espera a propagação do DNS (minutos a algumas horas). Abre
   https://workhubcrm.com.br e confirma que aparece o ecrã de login do
   WorkHub com cadeado (HTTPS). O Railway emite o certificado sozinho.
Enquanto o DNS não propaga, podes testar pelo endereço temporário do
   Railway (*.up.railway.app) — o login e as funções são as mesmas.
Ligar o Meta (OAuth com o Facebook) — antes de os clientes ligarem
Sem isto, o botão Conectar com o Facebook mostra a mensagem de
configuração e só funciona a ligação manual. **Nunca envies o segredo da
app (META_APP_SECRET) nem tokens por chat, e-mail ou print.**
1. Criar a app no Meta for Developers
Vai a https://developers.facebook.com → My Apps → Create App.
Escolhe o tipo Business (é o tipo certo para anúncios e leads).
Dá-lhe o nome WorkHub by Worklab e liga-a à conta Business da
   Worklab, se pedirem.
No painel da app, anota o App ID e o App Secret (Settings →
   Basic). São as variáveis META_APP_ID e META_APP_SECRET no Railway.
2. Adicionar os produtos
Facebook Login → Add. Em Settings (Facebook Login):
Valid OAuth Redirect URIs: adiciona exatamente
     https://workhubcrm.com.br/api/crm/meta/oauth/callback
     (troca o domínio se usares outro; tem de ser igual ao
     META_REDIRECT_URI / BASE_URL do Railway).
Webhooks → Add. Escolhe o objeto Page:
Callback URL: https://workhubcrm.com.br/webhooks/meta
Verify Token: a frase que puseste em
     META_WEBHOOK_VERIFY_TOKEN no Railway (tem de ser igual).
Clica em Verify and Save. O campo leadgen só aparece para
     subscrever depois de a verificação passar.
Subscreve o campo leadgen.
3. Pedir as permissões (App Review)
Em App Review → Permissions and Features, pede Advanced Access
para cada uma, com um vídeo curto do ecrã a mostrar o uso no WorkHub:
Permissão
Para quê
public_profile
Identificar quem ligou
pages_show_list
Listar as Páginas do cliente
pages_read_engagement
Ler dados da Página
pages_manage_ads
Ler leads (junto com leads_retrieval)
pages_manage_metadata
Subscrever a Página ao webhook leadgen
ads_read
Ler contas e resultados de anúncios
ads_management
Exigida pelo Meta para ler leads
leads_retrieval
Ler formulários e leads
business_management
Listar contas de anúncios do negócio
A app também precisa de Business Verification (verificação da empresa)
para o acesso avançado. Enquanto o App Review não estiver aprovado, só
tu e as pessoas com papel na app (Admin/Developer/Tester) conseguem
ligar — serve para testar, não para clientes reais.
4. Variáveis no Railway (serviço workhub-public → Variables)
Variável
Valor
META_APP_ID
App ID da app
META_APP_SECRET
App Secret da app
META_TOKEN_KEY
64 caracteres hex (gera com node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
BASE_URL
https://workhubcrm.com.br
META_WEBHOOK_VERIFY_TOKEN
A mesma frase do passo 2
Depois de guardar, faz Redeploy.
5. Testar a ligação (antes de abrir a clientes)
Entra no CRM da empresa de teste com o acesso do cliente.
Abre Meta Ads → Conectar com o Facebook → faz login com o
   Facebook e aprova as permissões.
Quando aparecer Conectado, escolhe a conta de anúncios, a Página
   e o formulário, e clica em Guardar seleção.
Confirma que o relatório mostra gasto, alcance, impressões, cliques e
   leads, e que o botão Atualizar agora funciona.
Faz um lead de teste no formulário e confirma que cai em Novo no
   funil em segundos (webhook) ou, no máximo, na próxima sincronização
   (Sincronizar leads).
Se o webhook não disparar, verifica no Meta for Developers se o
   campo leadgen está subscrito (App → Webhooks → Page) e se a Página
   aceitou a subscrição.
O que é "tempo real" aqui
Leads do formulário: em tempo real pelo webhook leadgen
  (segundos), depois de aprovado o App Review e subscrita a Página.
Dados da campanha (gasto, alcance, impressões, cliques, CTR):
  o Meta atrasa-os alguns minutos; o relatório atualiza sozinho a cada
  60 segundos e tem o botão Atualizar agora. Não é segundo a
  segundo — ninguém consegue isso com a API do Meta.
Passo 5 — Primeiro acesso e teste com a Kairós (antes de abrir a outros)
Entra em https://workhubcrm.com.br com o separador Worklab e o teu
   OWNER_PIN.
Cria a empresa da Kairós (Empresas → Nova empresa) e define o acesso
   dela (Empresas → Acesso do cliente: email que ela te passar + código de
   acesso que tu criares). Envia-lhe o link + email + código por WhatsApp.
Entra no CRM dela e confirma que só vês os dados dela. Na vista Meta Ads,
   clica em Conectar com o Facebook e escolhe a conta de anúncios, a
   Página e o formulário dela (ver "Ligar o Meta" acima). A ligação manual
   continua disponível como alternativa.
Faz um lead de teste de ponta a ponta no formulário dela e confirma que
   cai em Novo no funil dela, com origem Meta Ads, e que repetir o envio
   não cria duplicado.
Só depois deste teste limpo é que se criam os acessos dos restantes
   clientes, um a um, confirmando a separação em cada um.
Passo 6 — Desligar o fluxo antigo (só depois do teste)
O fluxo atual (Make → recetor Railway → importação de 15 em 15 minutos)
mantém-se ativo até a entrega direta pelo webhook estar validada em
produção com a Kairós. Só depois se desliga o cenário do Make e o recetor
antigo. Não desligues nada antes.
Acessos demo (só em desenvolvimento local, com SEED_DEMO=true)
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
Em produção (SEED_DEMO=false) estas empresas não são criadas.
O que ficou por fazer (não fingir que está pronto)
Nada publicado: falta o Passo 1 (GitHub), o Passo 2 (Railway +
  Postgres), as variáveis do Passo 3 e o domínio do Passo 4. Tudo manual,
  do lado do João, com os passos acima.
Webhook direto do Meta ainda não validado em produção: o endereço
  POST https://workhubcrm.com.br/webhook/lead existe no código e foi
  testado localmente, mas a ligação oficial com o Meta (app no Meta for
  Developers, permissões de leads, registo do webhook no Meta) ainda não
  foi feita nem testada — depende da aprovação do Meta e pode pedir
  revisões. Até lá, o fluxo Make/Railway continua a ser a ponte.
Sem dados reais migrados: o sistema público arranca vazio (sem
  SEED_DEMO). As empresas, os leads, o financeiro e os contratos atuais
  têm de ser criados/migrados empresa a empresa, conferindo a separação em
  cada uma. Não foi feita migração automática dos dados do artifact.
WhatsApp oficial não ligado: continua só inbox/histórico/respostas
  rápidas/wa.me. O envio dentro do CRM depende da conta do WhatsApp
  Business, que estava restringida no Meta em 8 dez 2026 — frente separada,
  não bloqueia a publicação.
Checklist e comentários de tarefas: as tabelas existem na base de
  dados, mas não há endpoints próprios para checklist/comentários de
  tarefas — as tarefas têm estado, prioridade, responsável e prazo.
Testes em produção com Postgres ainda por fazer: o backend foi
  testado com o modo JSON local e a lógica Postgres usa as mesmas
  consultas, mas o primeiro arranque com DATABASE_URL real ainda tem de
  ser confirmado nos logs do Railway (tabelas criadas, seed desligado,
  login do dono a funcionar).
Cópias de segurança: ativar as cópias automáticas do Postgres do
  Railway desde o primeiro dia e testar um restauro antes de abrir a
  terceiros — cópia nunca restaurada não é garantia.
Próximo passo manual do João
**Passo 1: criar o repositório workhub-public no GitHub e subir esta
pasta** (os comandos estão no Passo 1 acima). Quando o repositório
estiver criado, diz-me e avançamos para o Passo 2 no Railway, com prints
da tela como fizemos no registo do domínio.
