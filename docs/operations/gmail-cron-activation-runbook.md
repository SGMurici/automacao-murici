# Runbook — ativação tardia do Gmail worker no Render

**Estado:** preparado, não provisionado. Não criar serviço nem configurar secrets nesta fase. O usuário decidiu iniciar gastos recorrentes somente próximo da entrega.

## Topologia escolhida

Criar um Cron Job independente para o processo Gmail. Não reutilizar nem alterar o scheduler existente.

- Tipo: Cron Job separado.
- Agenda inicial: a cada 5 minutos.
- Comando: `python gmail_event_worker_service.py --once --max-events 10`.
- Cada execução processa no máximo 10 eventos e encerra quando a fila fica vazia.
- A garantia de não sobreposição do Cron do Render aplica-se ao mesmo job.
- Migrar para Background Worker contínuo somente se backlog/SLA exigir latência menor que cinco minutos.

## Variáveis de ambiente

Configurar somente na ativação, por secret manager do Render. Nunca registrar valores em Git, Notion, logs ou chat.

| Nome | Origem/uso |
|---|---|
| `GMAIL_WORKER_DATABASE_URL` | URL Neon usando exclusivamente `kappa_gmail_integrations_runtime_login`; exigir TLS/ `sslmode=require` |
| `TOKEN_ENCRYPTION_KEY` | Mesmo material de chave usado pelo serviço web para descriptografar tokens já persistidos; copiar por mecanismo seguro do Render, sem revelar valor |
| `GOOGLE_CLIENT_ID` | Mesmo client OAuth Google já aprovado para o serviço web |
| `GOOGLE_CLIENT_SECRET` | Mesmo secret OAuth Google, transferido por mecanismo seguro |

Não configurar `DATABASE_URL` como fallback. O worker deve falhar fechado se `GMAIL_WORKER_DATABASE_URL` estiver ausente, se TLS não for negociado ou se o principal/membership estiver incorreto.

## Checklist de ativação

1. Confirmar que o lançamento está próximo e obter aprovação do custo recorrente.
2. Confirmar a migration corretiva 0048 aplicada e ACLs legadas removidas na branch alvo de homologação.
3. Gerar password forte para `kappa_gmail_integrations_runtime_login` no Neon; não reutilizar a senha de outro serviço.
4. Construir `GMAIL_WORKER_DATABASE_URL` com host/database corretos, usuário dedicado e `sslmode=require`.
5. Configurar secrets no Render sem os expor ao chat/repositório.
6. Criar Cron Job separado no mesmo ambiente/região do backend, após confirmar região atual do web service.
7. Definir agenda `*/5 * * * *` e comando acima.
8. Executar smoke test com conta de homologação dedicada e consentimento Google interativo; confirmar Gmail read-only e até 20 mensagens dos últimos 30 dias.
9. Validar logs sem conteúdo de mensagens, tokens ou identificadores sensíveis.
10. Confirmar claim/ack/retry, resumo agregado, expiração 90 dias, exclusão manual e revogação por desconexão.
11. Definir alerta operacional para backlog, falhas consecutivas e tempo de execução.
12. Registrar custo real após o primeiro ciclo e comparar com o orçamento aprovado.

## Custo e controle

Estimativa de referência consultada em 06/12/2026 para Cron 0.5 CPU/512 MB: US$0.00016/minuto, mínimo aproximado US$1/mês por job. Com agenda a cada 5 minutos e execução média de 1 minuto, estimativa aproximada de US$1,38/mês. Execuções mais longas elevam o custo.

A estimativa não é uma autorização para provisionar. **Não criar o Cron Job até a proximidade da entrega e confirmação explícita do custo.** O serviço web e o scheduler atual permanecem inalterados.

## Rollback

- Desativar o Cron Job dedicado.
- Revogar a membership do login Gmail no executor dedicado se o worker não for mais necessário.
- Revogar o consentimento/processamento ou desconectar a conta conforme a decisão do titular.
- Não apagar nem rotacionar a chave de criptografia do serviço web sem plano de migração dos tokens já persistidos.
