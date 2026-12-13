# KAPPA ↔ LinkedIn — contrato bidirecional de API

**Status:** arquitetura aprovada para implementação em etapas; nenhum endpoint de analytics está liberado em produção por este documento.

## Objetivo

A integração LinkedIn do KAPPA tem dois fluxos de primeira classe:

1. **Envio:** conectar a conta do cliente, aprovar o conteúdo e publicar texto com idempotência e reconciliação.
2. **Retorno:** coletar métricas autorizadas, armazenar snapshots históricos e disponibilizar consultas autenticadas ao app.

A publicação não deve depender da autorização de analytics. A indisponibilidade ou falta de aprovação de analytics nunca pode bloquear o OAuth de publicação, a fila de posts ou o status da conta de publicação.

## Auditoria do bloqueio atual e alternativa externa pesquisada (11/12/2026)

### Bloqueios confirmados na implementação legada

A implementação anterior **ainda bloqueia analytics automático** por quatro razões independentes:

1. `LINKEDIN_ANALYTICS_AUTOMATIC_ENABLED` usa default `false`; com a configuração ausente, `POST /analytics/collect` retorna HTTP 410 sem consultar o LinkedIn.
2. A rotina legada obtém token por `linkedin_token_from_database()` e percorre `editorial_posts` globais; não está ligada à conexão session-bound por cliente criada no OAuth novo.
3. O OAuth session-bound valida igualdade exata com `PUBLISHING_SCOPES = {openid, profile, email, w_member_social}`. Adicionar `r_member_postAnalytics` ao mesmo consentimento faria o callback rejeitar o conjunto de scopes; ainda não há fluxo de consentimento separado para analytics.
4. A migration legada 0015 cria snapshots e collection runs sem tenant/usuário/conexão. Ela não pode ser fonte de verdade de analytics multi-tenant.

### Defeito identificado na primeira versão do novo cliente direto

A primeira versão de `linkedin_analytics_client.py` usava `ugcPost` como tipo no filtro Rest.li. A documentação oficial exige `ugc` para URNs `urn:li:ugcPost` e `share` para URNs `urn:li:share`. Corrigido na branch desta PR e coberto por teste específico. Isso corrige o contrato de request, mas não substitui aprovação/consentimento OAuth nem habilita os endpoints/worker.

### API alternativa encontrada: Ayrshare

Ayrshare é a alternativa mais adequada encontrada para um SaaS multi-cliente porque oferece API de publicação e analytics, com perfil separado por cliente. Sua documentação confirma:
- Analytics por post e por conta LinkedIn.
- Consulta de analytics de publicações que não foram publicadas pela Ayrshare, usando o Social Post ID e `searchPlatformId=true`; o perfil LinkedIn conectado deve ser proprietário da publicação.
- Analytics de perfil pessoal com seguidores e séries de crescimento; exemplos de post pessoal incluem impressões, alcance único, reações, comentários, compartilhamentos e métricas de vídeo.
- `lastUpdated` e `nextUpdate` para controlar a frequência de atualização e evitar polling inútil.
- Gestão de múltiplos clientes via User Profiles/Profile Keys.

**Custo e risco financeiro:** a página pública exibe Launch a US$299/mês para até 10 perfis e Business a partir de US$599/mês para 30 perfis; a oferta multi-user informa início em US$499/mês com faturamento anual. Valores sujeitos a negociação/atualização. É custo recorrente alto para validar o produto em estágio inicial.

**Limitações e validação obrigatória:** a cobertura de métricas pessoais e por post deve ser confirmada em sandbox com uma conta pessoal real do LinkedIn antes da contratação. A documentação mostra métricas extensas para membros, mas os dados e escopos efetivos dependem do perfil reautorizado e do acesso do provedor. Não presumir equivalência integral a todas as 11 métricas nativas em todos os tipos de publicação.

### Outra opção avaliada: Metricool API

Metricool oferece API para exportar métricas e programar/publicar posts, mas a API está disponível apenas em planos Advanced/Custom. A própria documentação de suporte informa que, em perfis pessoais do LinkedIn, métricas por post só ficam disponíveis para conteúdos publicados pelo Metricool. Isso acoplaria a publicação do KAPPA a outro fornecedor e não resolve bem o histórico de posts publicados diretamente pelo KAPPA.

### Decisão técnica recomendada

- **Não substituir imediatamente** a API oficial LinkedIn por uma API paga. Primeiro manter o adaptador nativo como provider primário, corrigido, com OAuth analytics separado e capability própria.
- Projetar uma interface provider-agnostic para que Ayrshare possa ser ligado como provider alternativo sem reescrever o domínio de snapshots e analytics.
- Fazer prova de conceito Ayrshare apenas após cotação/avaliação de custo e teste de escopo/retorno de métricas para perfil pessoal. Se aprovado, começar com piloto limitado; não tornar o custo obrigatório para todos os clientes.
- Não usar scraping, automação de navegador ou APIs não oficiais para contornar permissões do LinkedIn.

Fontes oficiais consultadas:
- LinkedIn Member Post Statistics: https://learn.microsoft.com/en-us/linkedin/marketing/community-management/members/post-statistics?view=li-lms-2026-09
- LinkedIn Increasing Access: https://learn.microsoft.com/en-us/linkedin/marketing/increasing-access?view=li-lms-2026-05
- Ayrshare Analytics overview: https://app.ayrshare.com/docs/apis/analytics/overview
- Ayrshare Analytics by Social ID: https://app.ayrshare.com/docs/apis/analytics/social-by-id
- Ayrshare Social Analytics: https://app.ayrshare.com/docs/apis/analytics/social
- Ayrshare pricing: https://www.ayrshare.com/pricing/
- Metricool API access: https://help.metricool.com/basic-guide-for-api-integration-r97af
- Metricool LinkedIn analytics availability: https://help.metricool.com/your-metrics-in-metricool-full-guide-pcwam

## Limite real da API LinkedIn

A API oficial `memberCreatorPostAnalytics` oferece consultas de um post (`q=entity`) e agregadas para o membro autenticado (`q=me`). A permissão necessária é `r_member_postAnalytics`, vinculada ao produto Community Management API. As métricas documentadas incluem impressões, membros alcançados, reações, comentários, compartilhamentos e, conforme o tipo de consulta, salvamentos, envios, cliques e conversões de seguidores/visitas ao perfil.

O token precisa pertencer ao membro autor das publicações consultadas. O KAPPA não deve prometer analytics de posts de outros autores nem contornar a autorização do LinkedIn. Métricas indisponíveis por produto, escopo ou tipo de post devem retornar estado explícito de indisponibilidade, nunca valores estimados como se fossem dados oficiais.

Referências oficiais:
- Member Post Statistics: https://learn.microsoft.com/en-us/linkedin/marketing/community-management/members/post-statistics?view=li-lms-2026-06
- Increasing Access / permissões: https://learn.microsoft.com/en-us/linkedin/marketing/increasing-access?view=li-lms-2026-05
- Recent Marketing API Changes: https://learn.microsoft.com/en-us/linkedin/marketing/integrations/recent-changes?view=li-lms-2026-08

## Separação de consentimentos

- O OAuth de publicação atual permanece com `openid profile email w_member_social`.
- Analytics exige consentimento adicional `r_member_postAnalytics` e aprovação do produto Community Management API no Developer Portal.
- Não acrescentar o escopo de analytics ao fluxo de publicação existente como requisito obrigatório: isso poderia impedir a conexão/postagem de clientes que ainda não têm a permissão aprovada.
- Implementar autorização de analytics como capacidade opcional e independente, vinculada ao mesmo usuário/tenant/conta LinkedIn. O token de analytics deve ser criptografado e não pode ser retornado ao Android.
- O app deve exibir separadamente “Publicação conectada” e “Análise conectada / aguardando autorização”. Revogar analytics não deve revogar publicação e vice-versa.

## Contrato HTTP proposto

### Publicação — fluxo já existente

- `POST /api/v1/linkedin/oauth/start`
- `GET /api/v1/linkedin/oauth/callback`
- `POST /api/v1/linkedin/oauth/complete`
- `GET /api/v1/linkedin/oauth/status`
- `POST /api/v1/linkedin/oauth/revoke`
- `POST /api/v1/linkedin/publications` e endpoints de fila/reconciliação já definidos nas PRs de publicação.

### Analytics — fluxo adicional, sem acoplamento ao anterior

- `POST /api/v1/linkedin/analytics/oauth/start`: inicia consentimento separado para `r_member_postAnalytics`.
- `GET /api/v1/linkedin/analytics/oauth/callback`: callback HTTPS separado, com state de uso único e sem expor code/token.
- `POST /api/v1/linkedin/analytics/oauth/complete`: consome ticket one-time no mesmo Bearer session + tenant.
- `GET /api/v1/linkedin/analytics/status`: metadados e capacidades disponíveis, sem token.
- `POST /api/v1/linkedin/analytics/sync`: cria solicitação idempotente de coleta; não mantém requisição HTTP aberta enquanto consulta várias publicações.
- `GET /api/v1/linkedin/analytics/posts`: consulta paginada de snapshots apenas do usuário/tenant autenticado, com filtros de data, post e métrica.
- `GET /api/v1/linkedin/analytics/posts/{post_urn}/history`: série temporal de uma publicação pertencente à conexão do usuário/tenant.

Todas as rotas privadas exigem Bearer session ativa e `X-Tenant-ID` como seletor; a identidade e a membership são derivadas no banco. IDs enviados pelo cliente nunca são prova de propriedade. Respostas com dados de conta/analytics devem usar `Cache-Control: no-store` até existir política explícita de cache.

## Persistência e modelo analítico

Não reutilizar as tabelas legadas globais `linkedin_post_metrics` e `linkedin_metrics_collection_runs` como fonte de verdade multi-tenant. A migration legada 0015 não tem tenant/user/connection em seus snapshots.

Criar estruturas aditivas e tenant-scoped para:
- conexão de analytics (referência à conta LinkedIn, owner, tenant, escopos concedidos, ciphertext e expiração);
- collection runs (tenant, usuário solicitante, conexão, janela, estado, cursor, contagens e erro sanitizado);
- snapshots (tenant, usuário, conexão, URN do post, tipo de métrica, valor, agregação, período e instante da coleta, versão da API e proveniência);
- chave de idempotência e restrições que impeçam colisões/replays entre tenants.

Snapshots são append-only para preservar evolução histórica. Uma coleta repetida no mesmo instante lógico deve ser idempotente. O backend não deve guardar payload bruto desnecessário, token, authorization code, dados pessoais de engajadores ou conteúdo de comentários para fazer análise quantitativa.

A API de consulta deve devolver os valores e a proveniência: `source=linkedin_api`, `measured_at`, `api_version`, `metric_type`, `aggregation` e intervalo temporal. Ausência de métrica deve ser representada como ausente/não disponível, não como zero.

## Coleta e processamento

- Worker separado da API HTTP; limites de concorrência e chamadas por membro/app configuráveis.
- Paginação, backoff para 429/5xx e classificação de erros de autorização.
- Erro 401/403: marcar analytics como reautorização necessária; não alterar o status de publicação.
- Timeout/erro transitório: preservar último snapshot válido e reagendar com backoff.
- Coleta incremental e periódica; o primeiro snapshot define o início do histórico do KAPPA. Não prometer retroatividade que o LinkedIn não forneça.
- Cada coleta registra início/fim, versão da API, quantidade de posts/métricas e estado final.

## Contrato de análise no KAPPA

- Métricas nativas do LinkedIn permanecem separadas de métricas calculadas pelo KAPPA.
- Engajamento derivado deve explicitar fórmula e denominador; não misturar totais cumulativos com séries diárias.
- Hashtags e temas são derivados do conteúdo e histórico de cada cliente, individualmente. Não existe taxonomia global compartilhada entre clientes.
- Classificações sugeridas pela IA devem ser editáveis/confirmáveis e armazenadas no escopo do cliente.
- Histórico deve permitir comparação por publicação, janela temporal, tema e hashtag sem recalcular ou sobrescrever snapshots originais.

## Critérios de aceite antes de release

1. OAuth de publicação funciona mesmo quando analytics não está aprovado ou conectado.
2. Consentimento analytics é separado, revogável e não altera permissões de publicação.
3. Nenhum endpoint permite leitura cross-user/cross-tenant; testes PostgreSQL com roles reais.
4. Tokens permanecem cifrados e nunca aparecem em logs, respostas, exceções ou Android.
5. Coletas são idempotentes, têm backoff e não bloqueiam requests HTTP.
6. Métricas têm proveniência, timestamp, versão e semântica documentada.
7. Testes cobrem ausência de escopo, 401/403, 429, 5xx, timeout, resposta malformada, paginação, replay e isolamento entre tenants.
8. Nenhuma migration compartilhada, alteração Render, OAuth real ou publicação é feita sem gate separado e autorização.

## Implementação iniciada nesta branch

`linkedin_analytics_client.py` implementa a camada isolada de provider para consultas `q=entity` e `q=me`, valida URNs, versão YYYYMM, métricas/agregações permitidas, normaliza os elementos de resposta e limita tamanho/erros sem refletir conteúdo sensível. `tests/test_linkedin_analytics_client.py` cobre o contrato HTTP e as falhas de validação.

Esta primeira fatia não habilita OAuth de analytics, persistência, worker ou endpoints multi-tenant. Esses são os próximos blocos dependentes da migration/capabilities de analytics. Nenhuma configuração do LinkedIn, segredo, Render, banco compartilhado ou deploy foi alterado.
