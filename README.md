<p align="center"><img src="docs/images/banner.svg" alt="easypanel-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/easypanel-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/easypanel-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) para o Claude (ou qualquer cliente MCP) administrar um servidor com [Easypanel](https://easypanel.io): projetos, serviços, logs, variáveis, domínios, deploys e as demais operações da API do painel. Testado contra a API pública do Easypanel 2.33 em diante.

**Leitura livre. Toda mudança passa por prévia + código + confirmação.**

<p align="center"><img src="docs/images/fluxo-confirmacao.svg" alt="Nenhuma mudança sai sem prévia, código e confirmação" width="90%"></p>

> **Atenção:** este servidor pode reiniciar, apagar serviços e **rodar comandos de shell dentro dos seus containers**. Leia o [SECURITY.md](SECURITY.md), principalmente a seção sobre a confirmação ser uma convenção.

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Para ver logs, variáveis e status da VPS eu precisava abrir o painel. Os MCPs prontos da comunidade deixavam apagar serviço e reiniciar servidor livremente, com um token que dá acesso à VPS inteira. | Leitura livre e qualquer mudança só com prévia, código e confirmação. Se o painel mudar entre a prévia e o OK, a mudança é recusada em vez de sobrescrever. |

## Ferramentas

Leitura (executa direto, segredos mascarados):

| Ferramenta | Para quê |
|---|---|
| `visao_geral` | Projetos e serviços, tipo e estado, mais CPU/RAM/disco |
| `status_vps` | Sistema, armazenamento e versão do painel |
| `inspecionar_servico` | Configuração completa e erro detectado pelo painel |
| `ver_logs` | Últimas linhas do log, com filtro de texto |
| `ver_env` | Variáveis mascaradas; `revelar=["NOME"]` mostra uma específica (fica registrado) |
| `listar_containers` | Containers do serviço |
| `historico_deploys` | Últimos deploys; com `id_deploy`, o log de build |
| `checar_sites` | HTTP e validade do SSL dos domínios do painel |
| `listar_operacoes` / `descrever_operacao` / `ler_api` | Leitura de qualquer operação da API (~375) |
| `historico_acoes` | Trilha de auditoria |

Escrita (só prepara; executa em `confirmar_acao`):

| Ferramenta | Para quê |
|---|---|
| `preparar_servico` | Reiniciar, parar, iniciar ou fazer deploy (app, compose ou banco) |
| `preparar_env` | Criar, alterar ou remover variáveis sem mexer nas outras; recusa se mudaram no painel depois da prévia |
| `preparar_comando` | Comando de shell dentro do container |
| `preparar_operacao` | Qualquer escrita da API (domínios, backups, criar/apagar serviço...) |
| `confirmar_acao` / `cancelar_acao` / `acoes_pendentes` | Fila de confirmação |

Regras embutidas:

- O classificador leitura/escrita vem do `openapi.json` do próprio painel. Operação fora do spec é recusada.
- Código de confirmação: uso único, vale 15 minutos.
- Operações destrutivas (`destroy*`, `delete*`, `reboot`, `prune`, troca de senha ou credenciais, e comandos com `rm -r`/`DROP`...) exigem também `confirmo_irreversivel=true`. No caso de comandos de shell isso é uma heurística, não uma garantia (veja o SECURITY.md).
- O token do Easypanel nunca aparece em resposta nem em log, inclusive na URL dos WebSockets.
- Tudo que foi preparado, confirmado, cancelado ou revelado vai para a trilha de auditoria.

## Como instalar

1. **Token do painel:** Easypanel → Settings → API → Generate Token.
2. **Configure** copiando `.env.example` para `.env`:

| Variável | O que é | Onde o segredo vai |
|---|---|---|
| `EASYPANEL_URL` | Endereço do painel, sem barra no final | não é segredo |
| `EASYPANEL_TOKEN` | Token da API do Easypanel | **só no `.env` ou no painel de segredos do host, nunca no Git** |
| `MCP_SECRET` | Senha do endpoint (24+ caracteres) | idem. Gere com `python -c "import secrets;print(secrets.token_urlsafe(32))"` |
| `AUDITORIA_ARQUIVO` | Arquivo da trilha de auditoria | padrão `/data/auditoria.jsonl` |
| `VALIDADE_CONFIRMACAO_S` | Validade do código | padrão 900 s |
| `LOG_LEVEL`, `PORT` | Log e porta | padrão `INFO` e `8000` |

3. **Suba:**

```bash
docker compose up -d --build
```

O endpoint é `https://SEU-DOMINIO/<MCP_SECRET>/mcp` (ou `Authorization: Bearer <MCP_SECRET>` com a URL base, se o cliente permitir). `/health` responde sem senha; qualquer outro caminho devolve 404. Publique atrás de proxy reverso com HTTPS: o servidor não tem TLS.

4. **Conecte no Claude** como *conector personalizado* com essa URL.

> A URL com o segredo é a senha do MCP. Não cole em print, nota pública ou repositório. Se vazar, troque `MCP_SECRET` e reinicie.

## Sem Docker

```bash
pip install -r requirements.txt
cp .env.example .env   # preencha
set -a; . ./.env; set +a
AUDITORIA_ARQUIVO=./data/auditoria.jsonl python -m app.server
```

## Testes

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Os testes não usam a rede: simulam o painel.

## Licença

MIT. Veja [LICENSE](LICENSE).
