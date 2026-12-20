# -*- coding: utf-8 -*-
"""Servidor do QA Tester (só biblioteca padrão do Python).

Trava de autorização aplicada aqui também: alvo só entra com declaração,
confirmação digitada e validade; sonda ativa só depois do token verificado
em /.well-known/qa-tester.txt (ou laboratório local).
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import engine
from .catalogo import CASOS_MANUAIS, CHECAGENS, SUITES
from .report import relatorio_csv, relatorio_html, relatorio_json
from .store import Store, confere_senha

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONT = os.path.join(RAIZ, "front")
TIPOS_AUTORIZACAO = {"proprio", "autorizado", "laboratorio"}
STATUS_DEFEITO = {"aberto", "corrigindo", "reteste", "fechado", "aceito"}
RESULTADOS_MANUAL = {"aprovado", "reprovado", "nao_aplicavel"}
_tentativas_login = {}
_trava_execucao = threading.Lock()

# Modo público (publicado na internet): a trava aperta. Sem token de
# verificação conferido NENHUMA suíte roda — nem a passiva — e alvo
# local/laboratório não cadastra (localhost na nuvem seria a própria
# infraestrutura). Local, o comportamento original continua igual.
MODO_PUBLICO = (os.environ.get("QA_TESTER_MODO_PUBLICO") == "1"
                or bool(os.environ.get("VERCEL")))
LIMITE_EXECUCOES_DIA_PUBLICO = 20


def _alvo_publico(alvo):
    d = dict(alvo)
    d["local"] = bool(d["local"])
    d["verificado"] = bool(d.get("verificado_em")) or (d["local"] and not MODO_PUBLICO)
    d["instrucao_verificacao"] = (
        "Alvo local: verificação automática como laboratório." if d["local"] else
        f"Crie o arquivo /.well-known/qa-tester.txt no alvo contendo exatamente: "
        f"{d['token_verificacao']} — depois clique em Verificar.")
    return d


class Manipulador(BaseHTTPRequestHandler):
    store = None
    server_version = "QA-Tester"
    sys_version = ""

    # ---------- utilidades ----------
    def log_message(self, formato, *args):
        pass

    def _cabecalhos_seguranca(self, relatorio=False):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-Id", f"qa-{int(time.time() * 1000):x}")
        if relatorio:
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'")
        else:
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                             "base-uri 'self'; form-action 'self'")

    def _responder(self, status, corpo, tipo="application/json; charset=utf-8", extra=None):
        dados = corpo.encode("utf-8") if isinstance(corpo, str) else corpo
        self.send_response(status)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(dados)))
        self._cabecalhos_seguranca(relatorio=tipo.startswith("text/html") and b"relat" in dados[:200].lower())
        for nome, valor in (extra or {}).items():
            self.send_header(nome, valor)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(dados)

    def _json(self, status, objeto, extra=None):
        self._responder(status, json.dumps(objeto, ensure_ascii=False), extra=extra)

    def _erro(self, status, mensagem):
        self._json(status, {"erro": mensagem})

    def _corpo_json(self):
        tamanho = int(self.headers.get("Content-Length") or 0)
        if tamanho > 65536:
            raise ValueError("corpo grande demais")
        bruto = self.rfile.read(tamanho) if tamanho else b"{}"
        return json.loads(bruto.decode("utf-8") or "{}")

    def _usuario(self):
        cookies = self.headers.get("Cookie") or ""
        m = re.search(r"qa_sessao=([^;]+)", cookies)
        return self.store.usuario_da_sessao(m.group(1) if m else None)

    def _exige_usuario(self):
        usuario = self._usuario()
        if not usuario:
            self._erro(401, "Faz login primeiro, mano.")
        return usuario

    def _exige_cabecalho_csrf(self):
        if self.headers.get("X-QA-Tester") != "1":
            self._erro(403, "Requisição sem o cabeçalho do QA Tester (proteção anti-CSRF).")
            return False
        return True

    def _cookie_sessao(self, token):
        seguro = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return {"Set-Cookie": f"qa_sessao={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800{seguro}"}

    # ---------- rotas ----------
    def do_GET(self):
        rota = urllib.parse.urlparse(self.path)
        caminho, query = rota.path, urllib.parse.parse_qs(rota.query)
        try:
            if caminho in ("/", "/index.html"):
                return self._estatico("index.html", "text/html; charset=utf-8")
            if caminho == "/style.css":
                return self._estatico("style.css", "text/css; charset=utf-8")
            if caminho == "/app.js":
                return self._estatico("app.js", "text/javascript; charset=utf-8")
            if caminho == "/favicon.svg":
                return self._estatico("favicon.svg", "image/svg+xml")
            if caminho == "/api/eu":
                usuario = self._usuario()
                return self._json(200, {"usuario": (
                    {"id": usuario["id"], "nome": usuario["nome"], "email": usuario["email"]}
                    if usuario else None)})
            usuario = self._exige_usuario()
            if not usuario:
                return
            if caminho == "/api/catalogo":
                return self._json(200, {
                    "checagens": [
                        {"id": c[0], "nome": c[1], "familia": c[2], "severidade": c[3],
                         "nivel": c[4], "owasp": c[5], "cwe": c[6], "descricao": c[7],
                         "correcao": c[8]} for c in CHECAGENS],
                    "suites": [{"id": k, **{x: v[x] for x in ("nome", "descricao")},
                                "total": len(v["ids"])} for k, v in SUITES.items()],
                    "casos_manuais": [
                        {"id": c[0], "nome": c[1], "area": c[2], "severidade": c[3],
                         "owasp": c[4], "passos": c[5], "esperado": c[6]} for c in CASOS_MANUAIS],
                })
            if caminho == "/api/resumo":
                return self._resumo(usuario)
            if caminho == "/api/alvos":
                return self._json(200, {"alvos": [_alvo_publico(a) for a in self.store.alvos(usuario["id"])]})
            if caminho == "/api/execucoes":
                alvo_id = int(query["alvo"][0]) if "alvo" in query else None
                lista = self.store.execucoes(usuario["id"], alvo_id)
                for e in lista:
                    e.pop("resultados", None)
                return self._json(200, {"execucoes": lista})
            m = re.match(r"^/api/execucoes/(\d+)(?:/relatorio\.(html|json|csv))?$", caminho)
            if m:
                return self._execucao(usuario, int(m.group(1)), m.group(2))
            if caminho == "/api/defeitos":
                return self._json(200, {"defeitos": self.store.defeitos(usuario["id"])})
            m = re.match(r"^/api/alvos/(\d+)/casos-manuais$", caminho)
            if m:
                alvo = self.store.alvo(usuario["id"], int(m.group(1)))
                if not alvo:
                    return self._erro(404, "Alvo não encontrado.")
                return self._json(200, {"registros": self.store.casos_manuais(usuario["id"], alvo["id"])})
            if caminho == "/api/auditoria":
                return self._json(200, {"auditoria": self.store.auditoria(usuario["id"])})
            return self._erro(404, "Rota não encontrada.")
        except Exception as e:
            return self._erro(500, f"Erro interno: {type(e).__name__}")

    def do_POST(self):
        caminho = urllib.parse.urlparse(self.path).path
        try:
            if not self._exige_cabecalho_csrf():
                return
            dados = self._corpo_json()
            if caminho == "/api/cadastro":
                return self._cadastro(dados)
            if caminho == "/api/login":
                return self._login(dados)
            usuario = self._exige_usuario()
            if not usuario:
                return
            if caminho == "/api/logout":
                cookies = self.headers.get("Cookie") or ""
                m = re.search(r"qa_sessao=([^;]+)", cookies)
                self.store.apagar_sessao(m.group(1) if m else None)
                self.store.auditar(usuario["id"], "logout")
                return self._json(200, {"ok": True}, extra={
                    "Set-Cookie": "qa_sessao=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})
            if caminho == "/api/alvos":
                return self._criar_alvo(usuario, dados)
            m = re.match(r"^/api/alvos/(\d+)/verificar$", caminho)
            if m:
                return self._verificar_alvo(usuario, int(m.group(1)))
            m = re.match(r"^/api/alvos/(\d+)/executar$", caminho)
            if m:
                return self._executar(usuario, int(m.group(1)), dados)
            m = re.match(r"^/api/alvos/(\d+)/casos-manuais$", caminho)
            if m:
                return self._registrar_manual(usuario, int(m.group(1)), dados)
            if caminho == "/api/defeitos":
                return self._criar_defeito(usuario, dados)
            if caminho == "/api/defeitos/de-execucao":
                return self._defeito_de_execucao(usuario, dados)
            return self._erro(404, "Rota não encontrada.")
        except (ValueError, json.JSONDecodeError):
            return self._erro(400, "JSON inválido ou corpo grande demais.")
        except engine.AlvoBloqueado as e:
            return self._erro(400, str(e))
        except Exception as e:
            return self._erro(500, f"Erro interno: {type(e).__name__}")

    def do_PATCH(self):
        caminho = urllib.parse.urlparse(self.path).path
        try:
            if not self._exige_cabecalho_csrf():
                return
            usuario = self._exige_usuario()
            if not usuario:
                return
            dados = self._corpo_json()
            m = re.match(r"^/api/defeitos/(\d+)$", caminho)
            if m:
                status = dados.get("status")
                if status not in STATUS_DEFEITO:
                    return self._erro(400, f"Status válido: {', '.join(sorted(STATUS_DEFEITO))}")
                defeito = self.store.atualizar_defeito(usuario["id"], int(m.group(1)), status)
                if not defeito:
                    return self._erro(404, "Defeito não encontrado.")
                self.store.auditar(usuario["id"], "defeito_status",
                                   f"#{defeito['id']} -> {status}")
                return self._json(200, {"defeito": defeito})
            return self._erro(404, "Rota não encontrada.")
        except Exception as e:
            return self._erro(500, f"Erro interno: {type(e).__name__}")

    def do_DELETE(self):
        caminho = urllib.parse.urlparse(self.path).path
        try:
            if not self._exige_cabecalho_csrf():
                return
            usuario = self._exige_usuario()
            if not usuario:
                return
            m = re.match(r"^/api/alvos/(\d+)$", caminho)
            if m:
                if not self.store.apagar_alvo(usuario["id"], int(m.group(1))):
                    return self._erro(404, "Alvo não encontrado.")
                self.store.auditar(usuario["id"], "alvo_apagado", f"alvo {m.group(1)}")
                return self._json(200, {"ok": True})
            return self._erro(404, "Rota não encontrada.")
        except Exception as e:
            return self._erro(500, f"Erro interno: {type(e).__name__}")

    def do_OPTIONS(self):
        self._responder(204, b"", tipo="text/plain")

    # ---------- ações ----------
    def _estatico(self, nome, tipo):
        caminho = os.path.join(FRONT, nome)
        with open(caminho, "rb") as f:
            self._responder(200, f.read(), tipo=tipo)

    def _cadastro(self, dados):
        nome = str(dados.get("nome") or "").strip()
        email = str(dados.get("email") or "").strip().lower()
        senha = str(dados.get("senha") or "")
        if len(nome) < 2:
            return self._erro(400, "Me fala seu nome, mano (mínimo 2 letras).")
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return self._erro(400, "E-mail inválido.")
        if len(senha) < 8:
            return self._erro(400, "Senha com pelo menos 8 caracteres, tá ligado?")
        if self.store.usuario_por_email(email):
            return self._erro(409, "Já existe conta com esse e-mail. Faz login.")
        uid = self.store.criar_usuario(nome, email, senha)
        self.store.auditar(uid, "cadastro", email)
        token = self.store.criar_sessao(uid)
        return self._json(201, {"usuario": {"id": uid, "nome": nome, "email": email}},
                          extra=self._cookie_sessao(token))

    def _login(self, dados):
        email = str(dados.get("email") or "").strip().lower()
        senha = str(dados.get("senha") or "")
        chave = (self.client_address[0], email)
        agora_ts = time.time()
        tentativas = [t for t in _tentativas_login.get(chave, []) if agora_ts - t < 600]
        if len(tentativas) >= 10:
            return self._erro(429, "Muitas tentativas. Espera 10 minutos e tenta de novo.")
        usuario = self.store.usuario_por_email(email)
        if not usuario or not confere_senha(senha, usuario["senha_hash"]):
            tentativas.append(agora_ts)
            _tentativas_login[chave] = tentativas
            return self._erro(401, "E-mail ou senha não conferem.")
        _tentativas_login.pop(chave, None)
        self.store.auditar(usuario["id"], "login")
        token = self.store.criar_sessao(usuario["id"])
        return self._json(200, {"usuario": {"id": usuario["id"], "nome": usuario["nome"],
                                            "email": usuario["email"]}},
                          extra=self._cookie_sessao(token))

    def _criar_alvo(self, usuario, dados):
        nome = str(dados.get("nome") or "").strip()
        tipo = str(dados.get("tipo_autorizacao") or "")
        responsavel = str(dados.get("responsavel") or "").strip()
        escopo = str(dados.get("escopo") or "").strip()
        expira_txt = str(dados.get("autorizacao_expira") or "").strip()
        confirmacao = str(dados.get("confirmacao") or "").strip()
        if len(nome) < 2:
            return self._erro(400, "Dá um nome pro alvo, mano.")
        if tipo not in TIPOS_AUTORIZACAO:
            return self._erro(400, "Declara o tipo: próprio, autorizado ou laboratório.")
        if len(responsavel) < 2:
            return self._erro(400, "Quem é o responsável pela autorização? Sem nome, sem teste.")
        try:
            expira = date.fromisoformat(expira_txt)
        except ValueError:
            return self._erro(400, "Data de validade da autorização inválida.")
        if expira < date.today():
            return self._erro(400, "Autorização já vencida não cadastra. Renova com o dono primeiro.")
        if expira > date.today() + timedelta(days=366):
            return self._erro(400, "Validade máxima de 1 ano. Autorização eterna não existe, tá ligado?")
        url, host, local = engine.validar_url(str(dados.get("url") or ""))
        if MODO_PUBLICO and (local or tipo == "laboratorio"):
            return self._erro(400, "Na versão publicada só entra alvo público próprio/autorizado, "
                                   "com token de verificação. Laboratório local é na versão rodando na tua máquina.")
        engine.conferir_dns_publico(host)
        if tipo == "laboratorio" and not local:
            return self._erro(400, "Laboratório só vale pra localhost. Alvo remoto precisa ser próprio/autorizado.")
        if local and tipo == "autorizado":
            return self._erro(400, "Alvo local se declara como laboratório ou próprio.")
        esperado = f"AUTORIZO TESTAR {host}"
        if confirmacao.upper() != esperado.upper():
            return self._erro(400, f"Trava de autorização: digita exatamente «{esperado}» pra cadastrar.")
        alvo = self.store.criar_alvo(usuario["id"], {
            "nome": nome, "url": url, "host": host, "local": local,
            "tipo_autorizacao": tipo, "responsavel": responsavel, "escopo": escopo,
            "autorizacao_expira": expira_txt})
        self.store.auditar(usuario["id"], "alvo_cadastrado",
                           f"{nome} ({host}) tipo={tipo} responsável={responsavel} até {expira_txt}")
        return self._json(201, {"alvo": _alvo_publico(alvo)})

    def _verificar_alvo(self, usuario, alvo_id):
        alvo = self.store.alvo(usuario["id"], alvo_id)
        if not alvo:
            return self._erro(404, "Alvo não encontrado.")
        if alvo["local"] and not MODO_PUBLICO:
            return self._json(200, {"alvo": _alvo_publico(alvo),
                                    "mensagem": "Laboratório local já nasce verificado."})
        try:
            conferido = engine.verificar_token(alvo["url"], alvo["token_verificacao"])
        except Exception as e:
            return self._erro(502, f"Não consegui ler o token no alvo ({type(e).__name__}). "
                                   "Confere se o arquivo está no ar.")
        if not conferido:
            self.store.auditar(usuario["id"], "verificacao_falhou", alvo["host"])
            return self._erro(400, "Token não encontrado em /.well-known/qa-tester.txt. "
                                   "Confere o conteúdo exato e tenta de novo, mano.")
        alvo = self.store.marcar_verificado(usuario["id"], alvo_id)
        self.store.auditar(usuario["id"], "alvo_verificado", alvo["host"])
        return self._json(200, {"alvo": _alvo_publico(alvo),
                                "mensagem": "Autorização verificada. Sonda ativa liberada pra esse alvo."})

    def _executar(self, usuario, alvo_id, dados):
        alvo = self.store.alvo(usuario["id"], alvo_id)
        if not alvo:
            return self._erro(404, "Alvo não encontrado.")
        if date.fromisoformat(alvo["autorizacao_expira"]) < date.today():
            return self._erro(403, "Autorização vencida. A trava não deixa rodar; renova com o dono.")
        suite = str(dados.get("suite") or "completa")
        if suite not in SUITES:
            return self._erro(400, "Suíte desconhecida.")
        if MODO_PUBLICO and not alvo["verificado_em"]:
            return self._erro(403, "Versão publicada: nenhuma suíte roda sem o token de verificação "
                                   "conferido em /.well-known/qa-tester.txt. Prova o controle do alvo primeiro.")
        if MODO_PUBLICO:
            hoje = date.today().isoformat()
            feitas_hoje = sum(1 for e in self.store.execucoes(usuario["id"], limite=200)
                              if str(e["criado_em"]).startswith(hoje))
            if feitas_hoje >= LIMITE_EXECUCOES_DIA_PUBLICO:
                return self._erro(429, f"Limite de {LIMITE_EXECUCOES_DIA_PUBLICO} execuções por dia na versão publicada.")
        if not _trava_execucao.acquire(blocking=False):
            return self._erro(409, "Já tem uma execução rodando. Espera ela terminar, mano.")
        try:
            anteriores = self.store.execucoes(usuario["id"], alvo_id, limite=1)
            resultado = engine.executar(alvo["url"], suite,
                                        verificado=bool(alvo["verificado_em"]) or bool(alvo["local"]))
            execucao = self.store.salvar_execucao(usuario["id"], alvo_id, resultado)
        finally:
            _trava_execucao.release()
        comparacao = None
        if anteriores:
            comparacao = engine.comparar(
                {"nota": anteriores[0]["nota"], "resultados": anteriores[0]["resultados"]},
                {"nota": execucao["nota"], "resultados": execucao["resultados"]})
        self.store.auditar(usuario["id"], "execucao",
                           f"{alvo['host']} suíte={suite} nota={execucao['nota']} "
                           f"reprovados={execucao['placar'].get('reprovado', 0)}")
        return self._json(201, {"execucao": execucao, "comparacao": comparacao,
                                "alvo": _alvo_publico(alvo)})

    def _execucao(self, usuario, execucao_id, formato):
        execucao = self.store.execucao(usuario["id"], execucao_id)
        if not execucao:
            return self._erro(404, "Execução não encontrada.")
        if not formato:
            return self._json(200, {"execucao": execucao})
        alvo = self.store.alvo(usuario["id"], execucao["alvo_id"])
        nome_arquivo = f"qa-tester-execucao-{execucao_id}.{formato}"
        if formato == "html":
            return self._responder(200, relatorio_html(alvo, execucao),
                                   tipo="text/html; charset=utf-8")
        if formato == "json":
            return self._responder(200, relatorio_json(alvo, execucao), extra={
                "Content-Disposition": f'attachment; filename="{nome_arquivo}"'})
        return self._responder(200, relatorio_csv(execucao),
                               tipo="text/csv; charset=utf-8", extra={
                                   "Content-Disposition": f'attachment; filename="{nome_arquivo}"'})

    def _criar_defeito(self, usuario, dados):
        titulo = str(dados.get("titulo") or "").strip()
        if len(titulo) < 3:
            return self._erro(400, "Defeito precisa de título, mano.")
        severidade = dados.get("severidade") or "media"
        if severidade not in ("critica", "alta", "media", "baixa"):
            return self._erro(400, "Severidade inválida.")
        alvo_id = dados.get("alvo_id")
        if alvo_id and not self.store.alvo(usuario["id"], int(alvo_id)):
            return self._erro(404, "Alvo não encontrado.")
        defeito = self.store.criar_defeito(usuario["id"], {
            "alvo_id": int(alvo_id) if alvo_id else None,
            "titulo": titulo, "severidade": severidade,
            "descricao": str(dados.get("descricao") or ""),
            "reproducao": str(dados.get("reproducao") or "")})
        self.store.auditar(usuario["id"], "defeito_criado", titulo)
        return self._json(201, {"defeito": defeito})

    def _defeito_de_execucao(self, usuario, dados):
        execucao = self.store.execucao(usuario["id"], int(dados.get("execucao_id") or 0))
        if not execucao:
            return self._erro(404, "Execução não encontrada.")
        checagem = next((r for r in execucao["resultados"]
                         if r["id"] == dados.get("checagem_id")), None)
        if not checagem:
            return self._erro(404, "Checagem não encontrada nessa execução.")
        defeito = self.store.criar_defeito(usuario["id"], {
            "alvo_id": execucao["alvo_id"], "execucao_id": execucao["id"],
            "checagem_id": checagem["id"],
            "titulo": f"{checagem['nome']} — {checagem['status']}",
            "severidade": checagem["severidade"],
            "descricao": f"{checagem['descricao']}\nEvidência: {checagem['evidencia']}\n"
                         f"Correção sugerida: {checagem['correcao']}",
            "reproducao": f"1. Rodar a suíte {execucao['suite']} no alvo autorizado.\n"
                          f"2. Abrir a checagem «{checagem['nome']}» ({checagem['owasp']} · {checagem['cwe']}).\n"
                          f"3. Conferir a evidência registrada."})
        self.store.auditar(usuario["id"], "defeito_criado", defeito["titulo"])
        return self._json(201, {"defeito": defeito})

    def _registrar_manual(self, usuario, alvo_id, dados):
        alvo = self.store.alvo(usuario["id"], alvo_id)
        if not alvo:
            return self._erro(404, "Alvo não encontrado.")
        caso_id = str(dados.get("caso_id") or "")
        if caso_id not in {c[0] for c in CASOS_MANUAIS}:
            return self._erro(400, "Caso manual desconhecido.")
        resultado = str(dados.get("resultado") or "")
        if resultado not in RESULTADOS_MANUAL:
            return self._erro(400, "Resultado válido: aprovado, reprovado ou nao_aplicavel.")
        self.store.registrar_caso_manual(usuario["id"], alvo_id, caso_id, resultado,
                                         str(dados.get("observacao") or "")[:1000])
        self.store.auditar(usuario["id"], "caso_manual",
                           f"{alvo['host']} {caso_id} -> {resultado}")
        return self._json(200, {"registros": self.store.casos_manuais(usuario["id"], alvo_id)})

    def _resumo(self, usuario):
        alvos = self.store.alvos(usuario["id"])
        execucoes = self.store.execucoes(usuario["id"], limite=10)
        defeitos = self.store.defeitos(usuario["id"])
        ultima_por_alvo = {}
        for e in self.store.execucoes(usuario["id"], limite=200):
            ultima_por_alvo.setdefault(e["alvo_id"], e)
        return self._json(200, {
            "alvos": [_alvo_publico(a) for a in alvos],
            "ultima_nota_por_alvo": {str(k): {"nota": v["nota"], "conceito": v["conceito"],
                                              "criado_em": v["criado_em"], "suite": v["suite"]}
                                     for k, v in ultima_por_alvo.items()},
            "execucoes_recentes": [{k: e[k] for k in ("id", "alvo_id", "suite", "nota",
                                                      "conceito", "placar", "criado_em")}
                                   for e in execucoes],
            "defeitos_abertos": sum(1 for d in defeitos if d["status"] in ("aberto", "corrigindo", "reteste")),
            "defeitos": defeitos[:10],
            "total_checagens": len(CHECAGENS),
            "total_casos_manuais": len(CASOS_MANUAIS),
        })


def servir(porta=8765, banco=None):
    banco = banco or os.environ.get("QA_TESTER_BANCO") or os.path.join(RAIZ, "dados", "qa-tester.db")
    Manipulador.store = Store(banco)
    servidor = ThreadingHTTPServer(("127.0.0.1", porta), Manipulador)
    print(f"QA Tester na bancada: http://127.0.0.1:{porta}  (banco: {banco})")
    print("Só testa sistema próprio ou autorizado, tá ligado? Ctrl+C pra parar.")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nBancada fechada. Até a próxima, mano.")
