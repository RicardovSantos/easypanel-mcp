import asyncio
import json
import os
import tempfile

import httpx
import pytest

os.environ.setdefault("EASYPANEL_URL", "https://painel.teste")
os.environ.setdefault("EASYPANEL_TOKEN", "tok-super-secreto")
os.environ.setdefault("MCP_SECRET", "s" * 32)
os.environ["AUDITORIA_ARQUIVO"] = os.path.join(tempfile.mkdtemp(), "aud.jsonl")

from app import server  # noqa: E402
from app.easypanel import Easypanel  # noqa: E402
from app.seguranca import mascarar, mascarar_texto  # noqa: E402

SPEC = {
    "openapi": "3.1.1",
    "servers": [{"url": "/api"}],
    "paths": {
        "/listProjectsAndServices": {"get": {"summary": "lista"}},
        "/inspectAppService": {"get": {"parameters": [
            {"name": "projectName", "in": "query", "schema": {"type": "string"}},
            {"name": "serviceName", "in": "query", "schema": {"type": "string"}}]}},
        "/getServiceError": {"get": {}},
        "/updateAppEnv": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["projectName", "serviceName", "env"]}}}}}},
        "/restartAppService": {"post": {}},
        "/destroyAppService": {"post": {"summary": "apaga"}},
        "/getDockerContainers": {"get": {}},
    },
}


class Painel:
    def __init__(self):
        self.env = "PORT=3000\nDATABASE_URL=postgres://u:senha123@db:5432/x\nAPI_KEY=abc123456"
        self.posts = []

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer tok-super-secreto"
        p = req.url.path
        if p == "/api/openapi.json":
            return httpx.Response(200, json=SPEC)
        if p == "/api/listProjectsAndServices":
            return httpx.Response(200, json={"projects": [{"name": "loja"}], "services": [
                {"projectName": "loja", "name": "api", "type": "app", "enabled": True}]})
        if p == "/api/inspectAppService":
            return httpx.Response(200, json={"env": self.env, "source": {"type": "github"},
                                             "deploy": {"token": "segredo-deploy"}})
        if p == "/api/getServiceError":
            return httpx.Response(200)
        if req.method == "POST":
            corpo = json.loads(req.content or b"{}")
            self.posts.append((p, corpo))
            if p == "/api/updateAppEnv":
                self.env = corpo["env"]
            return httpx.Response(200)
        return httpx.Response(404, json={"message": "nao achei"})


@pytest.fixture
def painel():
    pn = Painel()
    novo = Easypanel("https://painel.teste", "tok-super-secreto")
    novo._http = httpx.AsyncClient(base_url="https://painel.teste", transport=httpx.MockTransport(pn.handler),
                                   headers={"Authorization": "Bearer tok-super-secreto"})
    server.ep = novo
    server.pendencias._acoes.clear()
    return pn


def run(c):
    return asyncio.run(c)


def test_leitura_recusa_escrita(painel):
    r = run(server.ler_api("restartAppService"))
    assert "escrita" in r and not painel.posts


def test_operacao_fora_do_spec(painel):
    assert "não existe" in run(server.ler_api("qualquerCoisa"))


def test_inspecao_mascara_segredos(painel):
    r = run(server.inspecionar_servico("loja", "api"))
    assert "senha123" not in r and "abc123456" not in r and "segredo-deploy" not in r
    assert "PORT=3000" in r


def test_ver_env_revelar(painel):
    r = run(server.ver_env("loja", "api"))
    assert "abc123456" not in r and "PORT=3000" in r
    r = run(server.ver_env("loja", "api", revelar=["API_KEY"]))
    assert "API_KEY=abc123456" in r and "senha123" not in r


def test_env_so_aplica_com_confirmacao(painel):
    prev = run(server.preparar_env("loja", "api", definir={"NOVA": "1", "API_KEY": "zzz999"}, remover=["PORT"]))
    assert "PRÉVIA" in prev and not painel.posts
    assert "zzz999" not in prev  # valor novo também aparece mascarado
    codigo = prev.split("Código: ")[1].split()[0]
    r = run(server.confirmar_acao(codigo))
    assert r.startswith("Feito")
    path, corpo = painel.posts[0]
    assert path == "/api/updateAppEnv"
    assert corpo["env"].splitlines() == [
        "DATABASE_URL=postgres://u:senha123@db:5432/x", "API_KEY=zzz999", "NOVA=1"]
    # código é de uso único
    assert "inválido" in run(server.confirmar_acao(codigo))


def test_env_recusa_se_mudou_depois_da_previa(painel):
    prev = run(server.preparar_env("loja", "api", definir={"X": "1"}))
    codigo = prev.split("Código: ")[1].split()[0]
    painel.env += "\nOUTRA=2"
    r = run(server.confirmar_acao(codigo))
    assert "mudaram depois da prévia" in r and not painel.posts


def test_irreversivel_exige_flag(painel):
    prev = run(server.preparar_operacao("destroyAppService", {"projectName": "loja", "serviceName": "api"}))
    assert "IRREVERSÍVEL" in prev
    codigo = prev.split("Código: ")[1].split()[0]
    r = run(server.confirmar_acao(codigo))
    assert "irreversível" in r and not painel.posts
    r = run(server.confirmar_acao(codigo, confirmo_irreversivel=True))
    assert r.startswith("Feito") and painel.posts[0][0] == "/api/destroyAppService"


def test_reiniciar_roteia_por_tipo(painel):
    prev = run(server.preparar_servico("loja", "api", "reiniciar"))
    assert "restartAppService" in prev and not painel.posts
    run(server.cancelar_acao(prev.split("Código: ")[1].split()[0]))
    assert "Nenhuma" in run(server.acoes_pendentes())


def test_mascarar_texto():
    t = mascarar_texto("conn postgres://admin:S3nh4@db/x Authorization: Bearer abcdefghijkl password=xyz")
    assert "S3nh4" not in t and "abcdefghijkl" not in t and "xyz" not in t
    assert mascarar({"apiToken": "123", "nome": "api", "ativo": True}) == {
        "apiToken": "•••• (3 caracteres)", "nome": "api", "ativo": True}


def test_auditoria_sem_segredo(painel):
    prev = run(server.preparar_env("loja", "api", definir={"API_KEY": "valorsecretoXYZ"}))
    run(server.confirmar_acao(prev.split("Código: ")[1].split()[0]))
    conteudo = open(os.environ["AUDITORIA_ARQUIVO"]).read()
    assert "valorsecretoXYZ" not in conteudo and "confirmado" in conteudo


def test_http_exige_segredo():
    app = server.criar_app()

    async def chamar(path, headers=None):
        t = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=t, base_url="http://x") as c:
            return await c.post(path, headers=headers or {}, json={})

    assert run(chamar("/mcp")).status_code == 404
    assert run(chamar("/errado/mcp")).status_code == 404
    async def health():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://x") as c:
            return await c.get("/health")
    assert run(health()).text == "ok"


def test_codigo_expira():
    from app.seguranca import Pendencias

    async def nada():
        return "ok"

    p = Pendencias(validade_s=900)
    acao = p.criar("teste", {}, nada)
    acao.criada_em -= 901
    assert p.retirar(acao.codigo) is None


def test_cancelar_descarta_e_codigo_desconhecido(painel):
    prev = run(server.preparar_servico("loja", "api", "reiniciar"))
    cod = prev.split("Código: ")[1].split()[0]
    assert run(server.cancelar_acao(cod)) == "Cancelada."
    assert "inválido" in run(server.confirmar_acao(cod))
    assert "inválido" in run(server.confirmar_acao("EP-00000"))
    assert not painel.posts


def test_codigo_vale_uma_vez(painel):
    prev = run(server.preparar_servico("loja", "api", "reiniciar"))
    cod = prev.split("Código: ")[1].split()[0]
    assert run(server.confirmar_acao(cod)).startswith("Feito")
    assert "inválido" in run(server.confirmar_acao(cod))
    assert len(painel.posts) == 1


def test_bearer_errado_404_e_certo_passa():
    app = server.criar_app()

    async def req(path, cab=None):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://x") as c:
            return await c.request("POST", path, headers=cab or {})

    assert run(req("/mcp", {"Authorization": "Bearer errado"})).status_code == 404
    assert run(req("/" + "y" * 32 + "/mcp")).status_code == 404
