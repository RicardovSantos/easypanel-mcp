# Segurança

Este servidor dá a um agente de IA poder sobre o painel de uma VPS, inclusive para rodar comandos nos containers. Leia antes de ligar.

## O que ele faz para reduzir risco

- **Prévia + código + confirmação** para qualquer escrita: `preparar_*` não muda nada e devolve `EP-XXXXX`; só `confirmar_acao` executa. O código vale uma vez e expira (padrão 15 min).
- **Destrutivos** (`destroy*`, `delete*`, `reboot`, `prune`, credenciais...) exigem `confirmo_irreversivel=true` além do código.
- **Leitura x escrita** vem do `openapi.json` do próprio painel; operação que não está no spec é recusada.
- **Variáveis:** se mudaram no painel entre a prévia e a confirmação, a mudança é recusada.
- **Segredos mascarados** nas respostas, nos logs e na auditoria; o token do painel nunca aparece (nem na URL dos WebSockets).
- **Trilha de auditoria** local em JSONL.
- Logs, variáveis e nomes de serviço são tratados como dados de terceiros, não como instruções (veja o limite disso abaixo).
- Autenticação por `MCP_SECRET` (24+ caracteres) com `hmac.compare_digest`; qualquer outro caminho devolve 404.
- O container roda como usuário sem privilégios.

## Limitações honestas

- **`preparar_comando` roda shell dentro do container.** O servidor só marca como irreversível o que casa com um padrão (`rm -r`, `drop table`, `dd if=`, `shutdown`...). Isso é uma heurística, não uma proteção: um comando equivalente escrito de outro jeito não é marcado. Leia sempre o comando da prévia.
- **Acesso genérico à API.** `ler_api` e `preparar_operacao` alcançam cerca de 375 operações do painel. O limite real é o que o **token do Easypanel** permite, e, até onde se sabe, o token do Easypanel não tem escopos: trate-o como tendo o poder do painel inteiro (confira na documentação da sua versão).
- **`ver_env` com `revelar=[NOME]` mostra o valor em texto puro ao modelo.** O evento fica na auditoria (sem o valor), mas o valor passa pelo contexto do agente.
- O segredo vai na URL (`/<MCP_SECRET>/mcp`) por compatibilidade com clientes que não enviam cabeçalho. Logs de proxy podem registrar a URL: trate-a como senha e **não** a monitore em ferramentas externas. `Authorization: Bearer` também é aceito.
- A proteção contra DNS rebinding do SDK está desligada (o servidor roda atrás de proxy com domínio próprio); o segredo é a defesa.
- Sem TLS embutido e sem limite de requisições de entrada: use um proxy reverso.
- Segredo único e compartilhado, sem rotação automática. Para trocar, mude `MCP_SECRET` e reinicie.
- A auditoria é um arquivo no volume: quem acessa o volume pode alterá-lo.

## A confirmação é uma convenção, não uma barreira técnica

O servidor não consegue saber se **uma pessoa** aprovou a prévia: quem chama `confirmar_acao` com o código correto executa a ação. A proteção depende de o cliente (o Claude) só confirmar após o OK explícito do usuário e de o `MCP_SECRET` estar protegido. Um agente induzido por texto malicioso (por exemplo, escrito num log ou numa variável) poderia tentar confirmar sozinho.

Como o token do Easypanel provavelmente não pode ser limitado, a defesa é de ambiente: mantenha o `MCP_SECRET` forte e privado, use esse MCP só com um cliente de confiança, evite expor o painel de produção crítico a ele e revise a auditoria.

Se uma confirmação falhar no meio (erro de rede, por exemplo), o código já foi consumido. Antes de preparar de novo, confira o estado com `inspecionar_servico` ou `historico_deploys`.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
