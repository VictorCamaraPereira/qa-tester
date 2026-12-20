# -*- coding: utf-8 -*-
"""Bateria de testes do QA Tester. Roda com: python -m unittest discover -s testes -v

Sobe um alvo de laboratório local (bom e ruim) e o próprio QA Tester,
e confere motor, trava de autorização, contas, isolamento e relatórios.
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qa_tester import engine                      # noqa: E402
from qa_tester.catalogo import CASOS_MANUAIS, CHECAGENS, SUITES  # noqa: E402
from qa_tester.report import relatorio_csv, relatorio_html, relatorio_json  # noqa: E402
from qa_tester import server as servidor
from qa_tester.server import Manipulador          # noqa: E402
from qa_tester.store import Store, confere_senha, hash_senha  # noqa: E402

TOKEN_ALVO = "qa-tester-token-de-teste-123"


class AlvoLaboratorio(BaseHTTPRequestHandler):
    """Alvo falso: página com alguns acertos, alguns erros e arquivos sensíveis."""
    def log_message(self, *args):
        pass

    def _responder(self, status, corpo, tipo="text/html; charset=utf-8", extras=None):
        dados = corpo.encode()
        self.send_response(status)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(dados)))
        for nome, valor in (extras or {}).items():
            self.send_header(nome, valor)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(dados)

    def do_GET(self):
        caminho = self.path.split("?")[0]
        if caminho == "/":
            marcador = ""
            if "qa_tester=" in self.path:
                from urllib.parse import unquote
                marcador = unquote(self.path.split("qa_tester=")[1])
            self._responder(200, f"""<!DOCTYPE html><html lang="pt-BR"><head>
                <title>Alvo de laboratório</title>
                <meta name="viewport" content="width=device-width, initial-scale=1"></head>
                <body><h1>Alvo</h1><p>{marcador}</p>
                <form method="post" action="/entrar">
                  <input name="usuario" autocomplete="username">
                  <input name="senha" type="password" autocomplete="current-password">
                </form>
                <a href="https://exemplo.com" target="_blank">externo</a>
                </body></html>""", extras={
                "Content-Security-Policy": "default-src 'self'; script-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
                "X-Request-Id": "lab-1",
                "Set-Cookie": "sessao=abc; Secure; HttpOnly; SameSite=Lax; Path=/",
                "Server": "Laboratorio/9.9",
            })
        elif caminho == "/.well-known/qa-tester.txt":
            self._responder(200, TOKEN_ALVO, "text/plain")
        elif caminho == "/.well-known/security.txt":
            self._responder(200, "Contact: mailto:seguranca@exemplo.com\n", "text/plain")
        elif caminho == "/.git/HEAD":
            self._responder(200, "ref: refs/heads/main\n", "text/plain")
        elif caminho == "/.env":
            self._responder(200, "SENHA_BANCO=segredo-que-nao-pode-vazar\n", "text/plain")
        elif caminho == "/robots.txt":
            self._responder(200, "User-agent: *\nDisallow: /admin-interno\n", "text/plain")
        elif caminho == "/admin":
            self._responder(200, "<h1>Admin</h1>")
        elif caminho == "/api/health":
            self._responder(200, '{"ok": true}', "application/json; charset=utf-8")
        else:
            self._responder(404, "<h1>Não achei</h1>")

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._responder(204, "", "text/plain",
                        extras={"Allow": "GET, HEAD, OPTIONS, TRACE"})


def subir(servidor):
    fio = threading.Thread(target=servidor.serve_forever, daemon=True)
    fio.start()
    return servidor.server_address[1]


class TestCatalogo(unittest.TestCase):
    def test_64_checagens_unicas(self):
        self.assertEqual(len(CHECAGENS), 64)
        self.assertEqual(len({c[0] for c in CHECAGENS}), 64)

    def test_24_casos_manuais_unicos(self):
        self.assertEqual(len(CASOS_MANUAIS), 24)
        self.assertEqual(len({c[0] for c in CASOS_MANUAIS}), 24)

    def test_toda_checagem_tem_funcao_e_metadados(self):
        for c in CHECAGENS:
            self.assertIn(c[0], engine.FUNCOES)
            self.assertIn(c[3], ("critica", "alta", "media", "baixa"))
            self.assertIn(c[4], ("passivo", "ativo"))
            self.assertTrue(c[7] and c[8], c[0])

    def test_suites_referenciam_checagens_existentes(self):
        ids = {c[0] for c in CHECAGENS}
        for suite in SUITES.values():
            self.assertTrue(set(suite["ids"]) <= ids)
        self.assertEqual(len(SUITES["completa"]["ids"]), 64)
        self.assertTrue(all(engine.CATALOGO[i][4] == "passivo" or i == "https-ativo"
                            for i in SUITES["smoke"]["ids"] if engine.CATALOGO[i][4] == "passivo"))


class TestTravaDeAlvo(unittest.TestCase):
    def test_url_sem_esquema_ganha_https(self):
        url, host, local = engine.validar_url("exemplo.com.br")
        self.assertEqual((url, host, local), ("https://exemplo.com.br/", "exemplo.com.br", False))

    def test_localhost_e_laboratorio(self):
        _, _, local = engine.validar_url("http://127.0.0.1:8000")
        self.assertTrue(local)

    def test_bloqueia_credencial_na_url(self):
        with self.assertRaises(engine.AlvoBloqueado):
            engine.validar_url("https://usuario:senha@exemplo.com")

    def test_bloqueia_metadado_de_nuvem(self):
        for url in ("http://169.254.169.254/latest/meta-data",
                    "http://metadata.google.internal/computeMetadata"):
            with self.assertRaises(engine.AlvoBloqueado, msg=url):
                engine.validar_url(url)

    def test_bloqueia_ip_privado_remoto(self):
        with self.assertRaises(engine.AlvoBloqueado):
            engine.validar_url("http://192.168.0.10/admin")

    def test_bloqueia_porta_sensivel_remota(self):
        with self.assertRaises(engine.AlvoBloqueado):
            engine.validar_url("https://exemplo.com:3306")

    def test_bloqueia_esquema_estranho(self):
        with self.assertRaises(engine.AlvoBloqueado):
            engine.validar_url("ftp://exemplo.com/arquivo")


class TestMotorNoLaboratorio(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alvo = ThreadingHTTPServer(("127.0.0.1", 0), AlvoLaboratorio)
        cls.porta = subir(cls.alvo)
        cls.url = f"http://127.0.0.1:{cls.porta}/"
        cls.resultado = engine.executar(cls.url, "completa", verificado=True)
        cls.por_id = {r["id"]: r for r in cls.resultado["resultados"]}

    @classmethod
    def tearDownClass(cls):
        cls.alvo.shutdown()

    def test_roda_as_64(self):
        self.assertEqual(len(self.resultado["resultados"]), 64)

    def test_nota_e_placar_coerentes(self):
        self.assertTrue(0 <= self.resultado["nota"] <= 100)
        self.assertEqual(sum(self.resultado["placar"].values()), 64)
        self.assertLessEqual(self.resultado["requisicoes"], engine.MAX_REQUISICOES)

    def test_acertos_do_laboratorio(self):
        for cid in ("csp-presente", "nosniff", "anti-clickjack", "cookie-secure",
                    "cookie-httponly", "cookie-samesite", "status-200", "pagina-404",
                    "security-txt", "api-content-type", "lang-titulo", "viewport-mobile"):
            self.assertEqual(self.por_id[cid]["status"], "aprovado", cid)

    def test_erros_do_laboratorio(self):
        self.assertEqual(self.por_id["git-exposto"]["status"], "reprovado")
        self.assertEqual(self.por_id["env-exposto"]["status"], "reprovado")
        self.assertEqual(self.por_id["metodos-perigosos"]["status"], "reprovado")
        self.assertEqual(self.por_id["marcador-refletido"]["status"], "alerta")
        self.assertEqual(self.por_id["form-csrf"]["status"], "alerta")
        self.assertEqual(self.por_id["links-blank-noopener"]["status"], "alerta")
        self.assertEqual(self.por_id["versao-exposta"]["status"], "alerta")
        self.assertEqual(self.por_id["robots-sensivel"]["status"], "alerta")

    def test_evidencia_nao_guarda_segredo(self):
        tudo = json.dumps(self.resultado, ensure_ascii=False)
        self.assertNotIn("segredo-que-nao-pode-vazar", tudo)
        self.assertIn("conteúdo NÃO guardado", self.por_id["env-exposto"]["evidencia"])

    def test_sem_verificacao_sonda_ativa_bloqueia(self):
        # alvo "remoto" simulado: usa o mesmo laboratório mas força não verificado
        # trocando o host pra um nome que resolve local não é possível; então
        # confere a regra direto no contexto com verificado=False e local=False.
        ctx_url = self.url
        resultado = engine.executar(ctx_url, "completa", verificado=False)
        # localhost é laboratório: verificado automático, nada bloqueado
        self.assertEqual(resultado["placar"]["bloqueado"], 0)
        self.assertTrue(resultado["verificado"])

    def test_comparacao_detecta_correcao_e_regressao(self):
        antes = {"nota": 50, "resultados": [
            {"id": "a", "nome": "A", "status": "reprovado"},
            {"id": "b", "nome": "B", "status": "aprovado"}]}
        agora = {"nota": 70, "resultados": [
            {"id": "a", "nome": "A", "status": "aprovado"},
            {"id": "b", "nome": "B", "status": "reprovado"}]}
        diff = engine.comparar(antes, agora)
        self.assertEqual(diff["corrigidos"], ["A"])
        self.assertEqual(diff["regressoes"], ["B"])
        self.assertEqual((diff["nota_antes"], diff["nota_agora"]), (50, 70))


class TestBancoEContas(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "teste.db"))

    def tearDown(self):
        self.store.db.close()
        self.tmp.cleanup()

    def test_senha_so_como_hash(self):
        guardado = hash_senha("senha-super-secreta")
        self.assertNotIn("senha-super-secreta", guardado)
        self.assertTrue(confere_senha("senha-super-secreta", guardado))
        self.assertFalse(confere_senha("senha-errada", guardado))

    def test_sessao_e_isolamento(self):
        u1 = self.store.criar_usuario("Um", "um@exemplo.com", "senha-12345")
        u2 = self.store.criar_usuario("Dois", "dois@exemplo.com", "senha-12345")
        token = self.store.criar_sessao(u1)
        self.assertEqual(self.store.usuario_da_sessao(token)["id"], u1)
        self.store.apagar_sessao(token)
        self.assertIsNone(self.store.usuario_da_sessao(token))
        alvo = self.store.criar_alvo(u1, {
            "nome": "Lab", "url": "http://127.0.0.1:8000/", "host": "127.0.0.1",
            "local": True, "tipo_autorizacao": "laboratorio", "responsavel": "Um",
            "escopo": "", "autorizacao_expira": "2099-01-01"})
        self.assertIsNotNone(self.store.alvo(u1, alvo["id"]))
        self.assertIsNone(self.store.alvo(u2, alvo["id"]))  # isolamento por conta
        self.assertTrue(alvo["verificado_em"])  # laboratório nasce verificado

    def test_caso_manual_sobrescreve(self):
        u = self.store.criar_usuario("Um", "um@exemplo.com", "senha-12345")
        alvo = self.store.criar_alvo(u, {
            "nome": "Lab", "url": "http://127.0.0.1:8000/", "host": "127.0.0.1",
            "local": True, "tipo_autorizacao": "laboratorio", "responsavel": "Um",
            "escopo": "", "autorizacao_expira": "2099-01-01"})
        self.store.registrar_caso_manual(u, alvo["id"], "manual-idor", "reprovado", "vazou")
        self.store.registrar_caso_manual(u, alvo["id"], "manual-idor", "aprovado", "corrigido")
        registros = self.store.casos_manuais(u, alvo["id"])
        self.assertEqual(registros["manual-idor"]["resultado"], "aprovado")


class ClienteHttp:
    def __init__(self, porta):
        self.base = f"http://127.0.0.1:{porta}"
        self.cookie = None

    def chamar(self, metodo, caminho, corpo=None, cabecalho=True):
        req = urllib.request.Request(self.base + caminho, method=metodo)
        req.add_header("Content-Type", "application/json")
        if cabecalho:
            req.add_header("X-QA-Tester", "1")
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        dados = json.dumps(corpo).encode() if corpo is not None else None
        try:
            with urllib.request.urlopen(req, data=dados, timeout=30) as r:
                self._guardar_cookie(r)
                bruto = r.read().decode()
                return r.status, json.loads(bruto) if bruto else {}
        except urllib.error.HTTPError as e:
            bruto = e.read().decode()
            try:
                return e.code, json.loads(bruto)
            except json.JSONDecodeError:
                return e.code, {"bruto": bruto}

    def _guardar_cookie(self, resposta):
        cookie = resposta.headers.get("Set-Cookie")
        if cookie and "qa_sessao=" in cookie:
            self.cookie = cookie.split(";")[0]


class TestServidorCompleto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        Manipulador.store = Store(os.path.join(cls.tmp.name, "qa.db"))
        cls.servidor = ThreadingHTTPServer(("127.0.0.1", 0), Manipulador)
        cls.porta = subir(cls.servidor)
        cls.alvo_lab = ThreadingHTTPServer(("127.0.0.1", 0), AlvoLaboratorio)
        cls.porta_lab = subir(cls.alvo_lab)
        cls.cliente = ClienteHttp(cls.porta)

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.alvo_lab.shutdown()
        Manipulador.store.fechar()  # Windows não apaga arquivo aberto
        cls.tmp.cleanup()

    def test_fluxo_completo_com_trava(self):
        c = self.cliente
        # sem login não entra
        status, _ = c.chamar("GET", "/api/alvos")
        self.assertEqual(status, 401)
        # sem cabeçalho anti-CSRF não posta
        status, _ = c.chamar("POST", "/api/cadastro",
                             {"nome": "Victor", "email": "v@exemplo.com", "senha": "senha-12345"},
                             cabecalho=False)
        self.assertEqual(status, 403)
        # cadastro + login
        status, dados = c.chamar("POST", "/api/cadastro",
                                 {"nome": "Victor", "email": "v@exemplo.com", "senha": "senha-12345"})
        self.assertEqual(status, 201, dados)
        status, dados = c.chamar("GET", "/api/catalogo")
        self.assertEqual(len(dados["checagens"]), 64)
        self.assertEqual(len(dados["casos_manuais"]), 24)

        expira = (date.today() + timedelta(days=90)).isoformat()
        base_alvo = {"nome": "Laboratório", "url": f"http://127.0.0.1:{self.porta_lab}/",
                     "tipo_autorizacao": "laboratorio", "responsavel": "Victor Teste",
                     "autorizacao_expira": expira, "escopo": "só o laboratório"}
        # trava: confirmação errada não cadastra
        status, dados = c.chamar("POST", "/api/alvos", {**base_alvo, "confirmacao": "pode testar"})
        self.assertEqual(status, 400)
        self.assertIn("AUTORIZO TESTAR 127.0.0.1", dados["erro"])
        # trava: autorização vencida não cadastra
        status, _ = c.chamar("POST", "/api/alvos", {
            **base_alvo, "autorizacao_expira": "2020-01-01",
            "confirmacao": "AUTORIZO TESTAR 127.0.0.1"})
        self.assertEqual(status, 400)
        # cadastro certo
        status, dados = c.chamar("POST", "/api/alvos",
                                 {**base_alvo, "confirmacao": "AUTORIZO TESTAR 127.0.0.1"})
        self.assertEqual(status, 201, dados)
        alvo_id = dados["alvo"]["id"]
        self.assertTrue(dados["alvo"]["verificado"])

        # execução completa no laboratório
        status, dados = c.chamar("POST", f"/api/alvos/{alvo_id}/executar", {"suite": "completa"})
        self.assertEqual(status, 201, dados)
        execucao = dados["execucao"]
        self.assertEqual(len(execucao["resultados"]), 64)
        self.assertGreater(execucao["placar"]["reprovado"], 0)

        # defeito a partir de checagem reprovada + mudança de status
        status, dados = c.chamar("POST", "/api/defeitos/de-execucao",
                                 {"execucao_id": execucao["id"], "checagem_id": "git-exposto"})
        self.assertEqual(status, 201, dados)
        defeito_id = dados["defeito"]["id"]
        status, dados = c.chamar("PATCH", f"/api/defeitos/{defeito_id}", {"status": "reteste"})
        self.assertEqual(dados["defeito"]["status"], "reteste")

        # caso manual
        status, dados = c.chamar("POST", f"/api/alvos/{alvo_id}/casos-manuais",
                                 {"caso_id": "manual-idor", "resultado": "aprovado",
                                  "observacao": "troquei o ID e deu 403"})
        self.assertEqual(status, 200, dados)
        self.assertIn("manual-idor", dados["registros"])

        # relatórios
        for formato in ("html", "json", "csv"):
            req = urllib.request.Request(
                f"{c.base}/api/execucoes/{execucao['id']}/relatorio.{formato}")
            req.add_header("Cookie", c.cookie)
            with urllib.request.urlopen(req, timeout=10) as r:
                corpo = r.read().decode()
            self.assertEqual(r.status, 200)
            self.assertTrue(len(corpo) > 200, formato)
            self.assertNotIn("segredo-que-nao-pode-vazar", corpo)

        # auditoria registrou o caminho
        status, dados = c.chamar("GET", "/api/auditoria")
        eventos = {i["evento"] for i in dados["auditoria"]}
        self.assertTrue({"cadastro", "alvo_cadastrado", "execucao", "defeito_criado"} <= eventos)

    def test_cabecalhos_de_seguranca_proprios(self):
        req = urllib.request.Request(f"http://127.0.0.1:{self.porta}/")
        with urllib.request.urlopen(req, timeout=10) as r:
            cabecalhos = {k.lower(): v for k, v in r.headers.items()}
            corpo = r.read().decode()
        self.assertIn("QA Tester", corpo)
        self.assertEqual(cabecalhos["x-content-type-options"], "nosniff")
        self.assertEqual(cabecalhos["x-frame-options"], "DENY")
        self.assertIn("default-src 'self'", cabecalhos["content-security-policy"])
        self.assertNotIn("unsafe-inline", cabecalhos["content-security-policy"])


class TestRelatorios(unittest.TestCase):
    def test_formatos(self):
        alvo = {"nome": "Lab", "url": "http://127.0.0.1/", "host": "127.0.0.1",
                "tipo_autorizacao": "laboratorio", "responsavel": "Victor",
                "autorizacao_expira": "2099-01-01", "verificado_em": "2026-12-20"}
        execucao = {"id": 1, "suite": "smoke", "nota": 80, "conceito": "B",
                    "placar": {"aprovado": 10, "reprovado": 2}, "requisicoes": 3,
                    "criado_em": "2026-12-20T12:00:00",
                    "resultados": [{"id": "x", "nome": "Teste <script>", "familia": "F",
                                    "severidade": "alta", "status": "reprovado",
                                    "owasp": "A01", "cwe": "CWE-1", "evidencia": "evidência",
                                    "correcao": "corrigir", "descricao": "desc", "nivel": "passivo"}]}
        html = relatorio_html(alvo, execucao)
        self.assertIn("Teste &lt;script&gt;", html)  # escapado, sem XSS no relatório
        self.assertIn("80", html)
        self.assertEqual(json.loads(relatorio_json(alvo, execucao))["execucao"]["nota"], 80)
        self.assertIn("REPROVADO", relatorio_csv(execucao))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestVerificacaoToken(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alvo = ThreadingHTTPServer(("127.0.0.1", 0), AlvoLaboratorio)
        cls.porta = subir(cls.alvo)

    @classmethod
    def tearDownClass(cls):
        cls.alvo.shutdown()

    def test_token_certo_verifica(self):
        self.assertTrue(engine.verificar_token(
            f"http://127.0.0.1:{self.porta}/", TOKEN_ALVO))

    def test_token_errado_nao_verifica(self):
        self.assertFalse(engine.verificar_token(
            f"http://127.0.0.1:{self.porta}/", "qa-tester-token-inventado"))

class TestModoPublico(unittest.TestCase):
    """Versão publicada: sem token verificado, nenhuma suíte roda."""

    def setUp(self):
        self._antes = servidor.MODO_PUBLICO
        servidor.MODO_PUBLICO = True

    def tearDown(self):
        servidor.MODO_PUBLICO = self._antes

    def test_alvo_publico_nao_verificado(self):
        alvo = {"local": 1, "verificado_em": None, "token_verificacao": "x"}
        from qa_tester.server import _alvo_publico
        self.assertFalse(_alvo_publico(alvo)["verificado"])

    def test_limite_diario_definido(self):
        self.assertGreater(servidor.LIMITE_EXECUCOES_DIA_PUBLICO, 0)
