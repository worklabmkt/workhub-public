# WorkHub público — versão para publicar em workhubcrm.com.br

Versão standalone do WorkHub CRM, pronta para publicar no domínio
**workhubcrm.com.br** (registado por 1 ano, até 10 dez 2027) via GitHub + Railway.

> Nada aqui foi publicado. Não foi criado nenhum repositório GitHub, não foi
> alterado o WorkHub do Muse (artifact `workhub-crm`) nem nenhum dado real de
> cliente. Isto é só o código preparado, no workspace, à espera dos passos
> manuais abaixo.

## O que está dentro

```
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
```

**Pronto e testado localmente:** login separado (cliente: email + código de
acesso, sem senha; dono: PIN), isolamento total por empresa no servidor
(um cliente que peça dados de outra empresa recebe 403), empresas,
dashboard, funil Kanban de 7 etapas (Novo, Em atendimento, Qualificado,
Proposta enviada, Em negociação, Venda realizada, Perdido), leads,
follow-ups, equipa, campos personalizados por empresa, Meta Ads (ligação
conta/Página/formulário, campanhas, importação CSV, registo de
sincronizações), Relatórios por campanha (valores em falta mostram "—",
nunca inventados), WhatsApp (caixa de entrada, histórico, respostas rápidas,
botão wa.me — **sem envio oficial dentro do CRM**), Projetos internos
(Etapa 09, com modelos de onboarding tráfego/social/landing/audiovisual),
financeiro e contratos do lado Worklab, auditoria, e webhook público
`POST /webhook/lead` para receber leads do Meta diretamente (com segredo e
deduplicação por ID do Meta, telefone e email).

**Teste de integração feito em 10 dez 2026 (modo JSON local):**
`/health` OK; página, CSS e JS servidos (200); login demo
`demo@worklab.com.br` / `demo1234` OK com 9 leads; webhook com segredo
válido → 201 e lead criado; repetição do mesmo `meta_lead_id` →
`duplicado:true`; segredo errado → 401. Servidor de teste parado e dados
de teste apagados depois.

## Passo a passo — do código ao link público

### Passo 1 — Criar o repositório no GitHub
1. Vai a https://github.com/new e cria um repositório **público ou privado**
   com o nome `workhub-public` (o nome é livre; se for privado, o Railway
   continua a conseguir ler, desde que a conta GitHub esteja ligada).
2. No teu computador, dentro da pasta `public-version/`, corre:
   ```bash
   git init
   git add .
   git commit -m "WorkHub público — primeira versão"
   git branch -M main
   git remote add origin https://github.com/worklabmkt/workhub-public.git
   git push -u origin main
   ```
   Substitui `worklabmkt` pelo dono certo do repositório, se for outro.
   **Nunca** subas um ficheiro `.env` com segredos — o `.gitignore` já o
   exclui, tal como `data/` e `node_modules/`.

### Passo 2 — Criar o projeto no Railway
1. Abre https://railway.app/ e entra com o GitHub.
2. **New Project → Deploy from GitHub repo** → escolhe `workhub-public`.
3. Dentro do projeto, **New → Database → Add PostgreSQL**. O Railway cria a
   base de dados e a variável `DATABASE_URL` — **não escrevas esta variável
   à mão**, ela vem do Postgres do Railway.
4. Espera o primeiro deploy terminar. Se falhar, vê os logs do serviço
   (Deployments → View Logs) antes de mudar qualquer coisa.

### Passo 3 — Variáveis de ambiente (Railway → serviço → Variables)
Define estas variáveis **antes** de abrir o sistema pela primeira vez:

| Variável | Valor |
|---|---|
| `OWNER_PIN` | Um PIN só teu, para o lado Worklab. Ex.: um código de 4–6 dígitos que só tu saibas. Na primeira arranque, fica guardado com hash. |
| `WEBHOOK_SECRET` | **Gera um segredo novo e longo** (ex.: 32 caracteres aleatórios). É o segredo do `POST /webhook/lead`. Não reutilizes o segredo do recetor antigo sem confirmar — esse ficou por confirmar no Railway. |
| `SESSION_SECRET` | Um segredo longo e aleatório qualquer (só para sessões). |
| `SEED_DEMO` | `false` em produção, para não criar as empresas demo no sistema real. As demos servem para testar em local; em produção as empresas são criadas por ti. |

Não definas `DATABASE_URL` à mão (vem do Postgres) nem `PORT` (o Railway define).

Depois de guardar as variáveis, faz **Redeploy** do serviço.

### Passo 4 — Ligar o domínio workhubcrm.com.br
1. No Railway, no serviço do WorkHub: **Settings → Networking → Custom
   Domain** (ou "Add Domain") → escreve `workhubcrm.com.br` e confirma.
   O Railway mostra o destino DNS (um endereço CNAME, ex.:
   `xxx.up.railway.app`).
2. No Registro.br, abre o domínio `workhubcrm.com.br` → gestão de DNS →
   cria um registo **CNAME** para o domínio (ou `@`) a apontar para o
   endereço que o Railway deu. Guarda.
3. Espera a propagação do DNS (minutos a algumas horas). Abre
   https://workhubcrm.com.br e confirma que aparece o ecrã de login do
   WorkHub com cadeado (HTTPS). O Railway emite o certificado sozinho.
4. Enquanto o DNS não propaga, podes testar pelo endereço temporário do
   Railway (`*.up.railway.app`) — o login e as funções são as mesmas.

### Passo 5 — Primeiro acesso e teste com a Kairós (antes de abrir a outros)
1. Entra em https://workhubcrm.com.br com o separador **Worklab** e o teu
   `OWNER_PIN`.
2. Cria a empresa da **Kairós** (Empresas → Nova empresa) e define o acesso
   dela (Empresas → Acesso do cliente: email que ela te passar + código de
   acesso que tu criares). Envia-lhe o link + email + código por WhatsApp.
3. Entra no CRM dela e confirma que só vês os dados dela. Liga a conta de
   anúncios, a Página e o formulário dela na vista Meta Ads, como já está
   guardado no WorkHub atual.
4. Faz um lead de teste de ponta a ponta no formulário dela e confirma que
   cai em **Novo** no funil dela, com origem Meta Ads, e que repetir o envio
   não cria duplicado.
5. **Só depois** deste teste limpo é que se criam os acessos dos restantes
   clientes, um a um, confirmando a separação em cada um.

### Passo 6 — Desligar o fluxo antigo (só depois do teste)
O fluxo atual (Make → recetor Railway → importação de 15 em 15 minutos)
mantém-se ativo até a entrega direta pelo webhook estar validada em
produção com a Kairós. Só depois se desliga o cenário do Make e o recetor
antigo. Não desligues nada antes.

## Acessos demo (só em desenvolvimento local, com SEED_DEMO=true)

| Empresa demo | Email | Código |
|---|---|---|
| Horizonte Imóveis — Demo | demo@worklab.com.br | demo1234 |
| Patas & Pelos Pet Shop — Demo | petshop@demo.worklab.com.br | petshop1234 |
| Rota Livre Viagens — Demo | turismo@demo.worklab.com.br | turismo1234 |

Em produção (`SEED_DEMO=false`) estas empresas **não** são criadas.

## O que ficou por fazer (não fingir que está pronto)

- **Nada publicado:** falta o Passo 1 (GitHub), o Passo 2 (Railway +
  Postgres), as variáveis do Passo 3 e o domínio do Passo 4. Tudo manual,
  do lado do João, com os passos acima.
- **Webhook direto do Meta ainda não validado em produção:** o endereço
  `POST https://workhubcrm.com.br/webhook/lead` existe no código e foi
  testado localmente, mas a ligação oficial com o Meta (app no Meta for
  Developers, permissões de leads, registo do webhook no Meta) ainda não
  foi feita nem testada — depende da aprovação do Meta e pode pedir
  revisões. Até lá, o fluxo Make/Railway continua a ser a ponte.
- **Sem dados reais migrados:** o sistema público arranca vazio (sem
  SEED_DEMO). As empresas, os leads, o financeiro e os contratos atuais
  têm de ser criados/migrados empresa a empresa, conferindo a separação em
  cada uma. Não foi feita migração automática dos dados do artifact.
- **WhatsApp oficial não ligado:** continua só inbox/histórico/respostas
  rápidas/wa.me. O envio dentro do CRM depende da conta do WhatsApp
  Business, que estava restringida no Meta em 8 dez 2026 — frente separada,
  não bloqueia a publicação.
- **Checklist e comentários de tarefas:** as tabelas existem na base de
  dados, mas não há endpoints próprios para checklist/comentários de
  tarefas — as tarefas têm estado, prioridade, responsável e prazo.
- **Testes em produção com Postgres ainda por fazer:** o backend foi
  testado com o modo JSON local e a lógica Postgres usa as mesmas
  consultas, mas o primeiro arranque com `DATABASE_URL` real ainda tem de
  ser confirmado nos logs do Railway (tabelas criadas, seed desligado,
  login do dono a funcionar).
- **Cópias de segurança:** ativar as cópias automáticas do Postgres do
  Railway desde o primeiro dia e testar um restauro antes de abrir a
  terceiros — cópia nunca restaurada não é garantia.

## Próximo passo manual do João

**Passo 1: criar o repositório `workhub-public` no GitHub e subir esta
pasta** (os comandos estão no Passo 1 acima). Quando o repositório
estiver criado, diz-me e avançamos para o Passo 2 no Railway, com prints
da tela como fizemos no registo do domínio.
