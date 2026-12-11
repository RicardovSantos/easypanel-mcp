"""Cliente da API pública do Easypanel (versão 2.33 em diante).

A partir do 2.33 a API é achatada: cada operação vira /api/<operação>.
GET = leitura (parâmetros na query string, só texto), POST = escrita (JSON no corpo).
O OpenAPI do próprio painel (/api/openapi.json) diz qual é qual, e é a única fonte
que este cliente usa para classificar: operação fora do spec é recusada.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
import websockets

log = logging.getLogger("easypanel-mcp")

TIPO_PARA_SUFIXO = {
    "app": "App",
    "compose": "Compose",
    "postgres": "Postgres",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "mongo": "MongoDB",
    "redis": "Redis",
    "wordpress": "WordPress",
    "box": "Box",
}


class ErroEasypanel(Exception):
    """Erro com mensagem já segura para mostrar (sem token, sem corpo cru)."""


@dataclass
class Operacao:
    nome: str
    metodo: str  # "get" ou "post"
    resumo: str = ""
    parametros: dict[str, str] = field(default_factory=dict)  # só GET
    corpo: Any = None  # schema do corpo (POST)

    @property
    def leitura(self) -> bool:
        return self.metodo == "get"


def _resolver_ref(spec: dict, schema: Any, profundidade: int = 0) -> Any:
    """Expande $ref do OpenAPI (até 6 níveis) para o schema ficar legível."""
    if profundidade > 6:
        return schema
    if isinstance(schema, dict):
        if "$ref" in schema and isinstance(schema["$ref"], str) and schema["$ref"].startswith("#/"):
            alvo: Any = spec
            for parte in schema["$ref"][2:].split("/"):
                alvo = alvo.get(parte, {}) if isinstance(alvo, dict) else {}
            return _resolver_ref(spec, alvo, profundidade + 1)
        return {k: _resolver_ref(spec, v, profundidade + 1) for k, v in schema.items()}
    if isinstance(schema, list):
        return [_resolver_ref(spec, v, profundidade + 1) for v in schema]
    return schema


def operacoes_do_spec(spec: dict) -> dict[str, Operacao]:
    ops: dict[str, Operacao] = {}
    for caminho, metodos in (spec.get("paths") or {}).items():
        if not isinstance(metodos, dict):
            continue
        nome = caminho.strip("/")
        if nome.startswith("api/"):
            nome = nome[4:]
        if not nome or "/" in nome:
            continue  # rotas antigas (/rpc/ns/proc) e afins ficam de fora
        if "get" in metodos:
            info = metodos["get"] or {}
            params = {}
            for p in info.get("parameters") or []:
                p = _resolver_ref(spec, p)
                if isinstance(p, dict) and p.get("in") == "query":
                    tipo = (p.get("schema") or {}).get("type", "string")
                    params[p.get("name", "?")] = tipo
            ops[nome] = Operacao(nome, "get", info.get("summary", ""), params)
        elif "post" in metodos:
            info = metodos["post"] or {}
            corpo = (
                ((info.get("requestBody") or {}).get("content") or {})
                .get("application/json", {})
                .get("schema")
            )
            ops[nome] = Operacao(nome, "post", info.get("summary", ""), corpo=_resolver_ref(spec, corpo))
    return ops


class Easypanel:
    def __init__(self, url: str, token: str, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self._token = token
        self._http = httpx.AsyncClient(
            base_url=self.url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=timeout,
        )
        self._ops: dict[str, Operacao] | None = None
        self._ops_em: float = 0.0
        self._ops_por_minusculo: dict[str, str] = {}

    async def fechar(self) -> None:
        await self._http.aclose()

    # ------------------------------------------------------------------ spec
    async def operacoes(self, forcar: bool = False) -> dict[str, Operacao]:
        # Recarrega a cada 1h: se o painel atualizar, o mapa acompanha.
        if self._ops is not None and not forcar and time.time() - self._ops_em < 3600:
            return self._ops
        try:
            r = await self._http.get("/api/openapi.json")
            r.raise_for_status()
            ops = operacoes_do_spec(r.json())
        except Exception as e:  # noqa: BLE001
            log.warning("falha ao carregar openapi.json: %s", type(e).__name__)
            if self._ops is not None:
                return self._ops
            raise ErroEasypanel(
                "Não consegui carregar a lista de operações do painel (/api/openapi.json). "
                "Confira EASYPANEL_URL e o token."
            ) from None
        if not ops:
            raise ErroEasypanel("O OpenAPI do painel veio sem operações reconhecíveis.")
        self._ops, self._ops_em = ops, time.time()
        self._ops_por_minusculo = {k.lower(): k for k in ops}
        return ops

    async def operacao(self, nome: str) -> Operacao:
        ops = await self.operacoes()
        real = self._ops_por_minusculo.get((nome or "").strip().lower())
        if not real:
            raise ErroEasypanel(
                f"A operação '{nome}' não existe no painel. Use listar_operacoes para ver os nomes."
            )
        return ops[real]

    # --------------------------------------------------------------- chamadas
    @staticmethod
    def _corpo(r: httpx.Response) -> Any:
        if not r.content:
            return None
        try:
            return r.json()
        except ValueError:
            return r.text

    async def ler(self, nome: str, params: dict[str, Any] | None = None) -> Any:
        """Leitura. Recusa qualquer operação que o spec não marque como GET."""
        op = await self.operacao(nome)
        if not op.leitura:
            raise ErroEasypanel(f"'{op.nome}' é uma operação de escrita; ela precisa passar por confirmação.")
        params = {k: v for k, v in (params or {}).items() if v is not None}
        for k, v in params.items():
            if not isinstance(v, str):
                raise ErroEasypanel(
                    f"O parâmetro '{k}' precisa ser texto: a API pública do Easypanel não aceita "
                    "número ou lista na leitura. Omita esse parâmetro."
                )
        r = await self._http.get(f"/api/{op.nome}", params=params)
        return self._tratar(r, op.nome)

    async def escrever(self, nome: str, corpo: dict[str, Any] | None = None) -> Any:
        """Escrita crua. Só deve ser chamada por confirmar_acao, nunca direto por uma tool."""
        op = await self.operacao(nome)
        if op.leitura:
            raise ErroEasypanel(f"'{op.nome}' é leitura; use a ferramenta de leitura.")
        r = await self._http.post(f"/api/{op.nome}", json=corpo or {})
        return self._tratar(r, op.nome)

    def _tratar(self, r: httpx.Response, nome: str) -> Any:
        dados = self._corpo(r)
        if r.status_code >= 400:
            msg = ""
            if isinstance(dados, dict):
                msg = str(dados.get("message") or "")
                zod = (dados.get("data") or {}).get("zodErrors") if isinstance(dados.get("data"), dict) else None
                if zod:
                    msg += f" | campos inválidos: {json.dumps(zod, ensure_ascii=False)}"
            log.info("erro %s em %s", r.status_code, nome)
            raise ErroEasypanel(f"O painel respondeu {r.status_code} em {nome}. {msg[:500]}".strip())
        return dados

    # ------------------------------------------------------------ websockets
    async def _coletar_ws(
        self,
        caminho: str,
        params: dict[str, str],
        tempo_max: float = 8.0,
        ocioso: float = 1.0,
        max_msgs: int = 5000,
    ) -> list[str]:
        """Coleta mensagens de um WebSocket do painel (logs, shell).

        O Easypanel exige o token na query string do WebSocket, então a URL nunca
        aparece em erro ou log.
        """
        base = "wss" + self.url[5:] if self.url.startswith("https") else "ws" + self.url[4:]
        url = f"{base}{caminho}?{urlencode({'token': self._token, **params})}"
        msgs: list[str] = []
        inicio = time.monotonic()
        try:
            async with websockets.connect(url, open_timeout=6, max_size=8 * 1024 * 1024) as ws:
                while len(msgs) < max_msgs:
                    restante = tempo_max - (time.monotonic() - inicio)
                    if restante <= 0:
                        break
                    try:
                        m = await asyncio.wait_for(ws.recv(), timeout=min(ocioso, restante))
                    except asyncio.TimeoutError:
                        if msgs:
                            break
                        continue
                    except websockets.ConnectionClosed:
                        break
                    msgs.append(m.decode("utf-8", "replace") if isinstance(m, bytes) else m)
        except Exception as e:  # noqa: BLE001
            log.warning("websocket %s falhou: %s", caminho, type(e).__name__)
            raise ErroEasypanel(f"Falha na conexão com {caminho} do painel.") from None
        return msgs

    @staticmethod
    def _juntar(msgs: list[str]) -> str:
        saida = []
        for m in msgs:
            try:
                p = json.loads(m)
                saida.append(p["output"] if isinstance(p, dict) and isinstance(p.get("output"), str) else m)
            except ValueError:
                saida.append(m)
        return "".join(saida).replace("\r\n", "\n").replace("\r", "\n")

    async def logs(self, projeto: str, servico: str, compose: bool, linhas: int) -> str:
        msgs = await self._coletar_ws(
            "/ws/serviceLogs",
            {"service": f"{projeto}_{servico}", "compose": "true" if compose else "false"},
        )
        texto = self._juntar(msgs).rstrip("\n")
        return "\n".join(texto.split("\n")[-linhas:]) if texto else ""

    async def executar_no_container(self, container_id: str, comando: str) -> str:
        b64 = base64.b64encode(comando.encode()).decode()
        msgs = await self._coletar_ws(
            "/ws/containerShell", {"container": container_id, "command": b64}, tempo_max=30, ocioso=1.5
        )
        return self._juntar(msgs)

    # --------------------------------------------------------------- ajudas
    async def servicos(self) -> list[dict]:
        dados = await self.ler("listProjectsAndServices")
        return list((dados or {}).get("services") or []) if isinstance(dados, dict) else []

    async def tipo_do_servico(self, projeto: str, servico: str) -> str:
        for s in await self.servicos():
            if s.get("projectName") == projeto and s.get("name") == servico:
                return str(s.get("type") or "app")
        raise ErroEasypanel(f"Não achei o serviço '{servico}' no projeto '{projeto}'. Use visao_geral.")

    async def nome_operacao(self, verbo: str, tipo: str) -> str | None:
        """Ex.: ('restart', 'compose') -> 'restartComposeService', se existir no painel."""
        sufixo = TIPO_PARA_SUFIXO.get(tipo)
        if not sufixo:
            return None
        ops = await self.operacoes()
        nome = f"{verbo}{sufixo}Service"
        return nome if nome in ops else None
