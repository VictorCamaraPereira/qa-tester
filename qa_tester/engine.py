# -*- coding: utf-8 -*-
"""Motor de checagens do QA Tester.

Regras de segurança do próprio motor (trava de autorização):
- só GET/HEAD/OPTIONS, sequencial, com pausa e teto de requisições;
- sem brute force, sem exploração, sem payload destrutivo;
- sonda ativa só com autorização verificada (token) ou laboratório local;
- bloqueia metadado de nuvem, URL com credencial, esquema fora de http/https,
  hostname público resolvendo pra IP privado e redirect pra outro host;
- evidência truncada e sem guardar conteúdo de arquivo sensível.
"""
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .catalogo import CHECAGENS, SUITES

UA = "QA-Tester/1.0 (teste de seguranca autorizado; contato do responsavel no alvo)"
MAX_REQUISICOES = 40
PAUSA_SEGUNDOS = 0.12
TIMEOUT = 8
MAX_CORPO = 512 * 1024
HOSTS_BLOQUEADOS = {"metadata.google.internal", "metadata", "instance-data"}
IPS_BLOQUEADOS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
PORTAS_REMOTAS_BLOQUEADAS = {22, 23, 25, 3306, 5432, 6379, 27017, 9200, 11211}
PESO_SEVERIDADE = {"critica": 5, "alta": 4, "media": 3, "baixa": 2}


class AlvoBloqueado(Exception):
    pass


def host_local(host):
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local")


def validar_url(url):
    """Valida a URL do alvo. Retorna (url_normalizada, host, eh_local)."""
    url = (url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https"):
        raise AlvoBloqueado("Só aceito alvo http:// ou https://, mano.")
    if p.username or p.password:
        raise AlvoBloqueado("URL com usuário/senha embutido não entra. Tira a credencial da URL.")
    host = (p.hostname or "").lower()
    if not host or "." not in host and not host_local(host):
        raise AlvoBloqueado("Host inválido. Confere o endereço do alvo.")
    if host in HOSTS_BLOQUEADOS:
        raise AlvoBloqueado("Esse host é de metadado de nuvem. Bloqueado, sem exceção.")
    porta = p.port
    if porta and not host_local(host) and porta in PORTAS_REMOTAS_BLOQUEADAS:
        raise AlvoBloqueado(f"Porta {porta} em alvo remoto está bloqueada (serviço sensível).")
    # IP literal de metadado / privado em alvo remoto
    try:
        ip = ipaddress.ip_address(host)
        if str(ip) in IPS_BLOQUEADOS:
            raise AlvoBloqueado("IP de metadado de nuvem bloqueado.")
        if (ip.is_private or ip.is_loopback or ip.is_link_local) and not host_local(host):
            raise AlvoBloqueado("IP privado só entra como laboratório local (localhost).")
    except ValueError:
        pass
    normalizada = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))
    return normalizada, host, host_local(host)


def conferir_dns_publico(host):
    """Hostname público resolvendo pra IP privado = cara de SSRF. Bloqueia."""
    if host_local(host):
        return
    try:
        ipaddress.ip_address(host)
        return  # literal já conferido em validar_url
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise AlvoBloqueado(f"Não consegui resolver o host {host}. Confere o endereço.")
    for info in infos:
        ip_txt = info[4][0]
        if ip_txt in IPS_BLOQUEADOS:
            raise AlvoBloqueado("Host resolve pra IP de metadado de nuvem. Bloqueado.")
        ip = ipaddress.ip_address(ip_txt)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise AlvoBloqueado(
                f"O host {host} resolve pra IP interno ({ip_txt}). "
                "Isso tem cara de SSRF, então a trava bloqueou.")


class Resposta:
    def __init__(self, status, headers, corpo, url_final, tempo_ms, redirects=None, erro=None):
        self.status = status
        self.headers = headers or {}          # nome minusculo -> [valores]
        self.corpo = corpo or ""
        self.url_final = url_final
        self.tempo_ms = tempo_ms
        self.redirects = redirects or []
        self.erro = erro

    def header(self, nome):
        valores = self.headers.get(nome.lower())
        return valores[0] if valores else None

    def todos(self, nome):
        return self.headers.get(nome.lower(), [])


class _SemRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Contexto:
    """Coleta as respostas uma vez e reaproveita em todas as checagens."""

    def __init__(self, url, verificado):
        self.url, self.host, self.local = validar_url(url)
        conferir_dns_publico(self.host)
        self.verificado = verificado or self.local
        self.requisicoes = 0
        self._cache = {}
        self.principal = self.buscar(self.url)
        self.cert = self._info_certificado() if self.url.startswith("https://") else None

    # ---------- rede ----------
    def buscar(self, url, metodo="GET", headers_extra=None, seguir_redirect=True):
        chave = (metodo, url, tuple(sorted((headers_extra or {}).items())))
        if chave in self._cache:
            return self._cache[chave]
        if self.requisicoes >= MAX_REQUISICOES:
            resp = Resposta(0, {}, "", url, 0, erro="teto de requisições da execução atingido")
            self._cache[chave] = resp
            return resp
        if self.requisicoes:
            time.sleep(PAUSA_SEGUNDOS)
        self.requisicoes += 1
        inicio = time.time()
        redirects = []
        atual = url
        resp = None
        for _ in range(6):
            req = urllib.request.Request(atual, method=metodo)
            req.add_header("User-Agent", UA)
            req.add_header("Accept-Encoding", "gzip, deflate, br")
            for k, v in (headers_extra or {}).items():
                req.add_header(k, v)
            opener = urllib.request.build_opener(_SemRedirect)
            try:
                with opener.open(req, timeout=TIMEOUT) as r:
                    corpo = r.read(MAX_CORPO) if metodo != "HEAD" else b""
                    resp = Resposta(r.status, _headers_dict(r.headers), _decodificar(corpo, r.headers),
                                    atual, int((time.time() - inicio) * 1000), redirects)
            except urllib.error.HTTPError as e:
                corpo = e.read(MAX_CORPO) if metodo != "HEAD" else b""
                resp = Resposta(e.code, _headers_dict(e.headers), _decodificar(corpo, e.headers),
                                atual, int((time.time() - inicio) * 1000), redirects)
            except Exception as e:  # DNS, TLS, timeout, conexão recusada...
                resp = Resposta(0, {}, "", atual, int((time.time() - inicio) * 1000),
                                redirects, erro=f"{type(e).__name__}: {e}")
                break
            if seguir_redirect and resp.status in (301, 302, 303, 307, 308):
                destino = resp.header("location")
                if not destino:
                    break
                destino = urllib.parse.urljoin(atual, destino)
                host_destino = (urllib.parse.urlparse(destino).hostname or "").lower()
                redirects.append({"de": atual, "para": destino, "status": resp.status})
                if host_destino != self.host:
                    resp.erro = f"redirect pra outro host ({host_destino}); a trava não seguiu"
                    resp.redirects = redirects
                    break
                atual = destino
                continue
            break
        self._cache[chave] = resp
        return resp

    def caminho(self, caminho, metodo="GET", headers_extra=None, seguir_redirect=False):
        base = urllib.parse.urlparse(self.principal.url_final or self.url)
        url = urllib.parse.urlunparse((base.scheme, base.netloc, caminho, "", "", ""))
        return self.buscar(url, metodo=metodo, headers_extra=headers_extra,
                           seguir_redirect=seguir_redirect)

    def _info_certificado(self):
        p = urllib.parse.urlparse(self.url)
        porta = p.port or 443
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((self.host, porta), timeout=TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as tls:
                    cert = tls.getpeercert()
                    return {"versao_tls": tls.version(), "valido": True,
                            "vence": cert.get("notAfter"), "emissor": str(cert.get("issuer"))[:120]}
        except Exception as e:
            return {"versao_tls": None, "valido": False, "erro": f"{type(e).__name__}: {e}"}


def _headers_dict(headers):
    d = {}
    for nome, valor in headers.items():
        d.setdefault(nome.lower(), []).append(valor)
    return d


def _decodificar(corpo, headers):
    if not corpo:
        return ""
    codificacao = (headers.get("Content-Encoding") or "").lower()
    try:
        if "gzip" in codificacao:
            import gzip
            corpo = gzip.decompress(corpo)
        elif "deflate" in codificacao:
            import zlib
            corpo = zlib.decompress(corpo)
    except Exception:
        pass
    return corpo.decode("utf-8", errors="replace")[:MAX_CORPO]


def _ev(texto, limite=220):
    texto = re.sub(r"\s+", " ", str(texto or "")).strip()
    return texto[:limite] + ("…" if len(texto) > limite else "")


OK, FALHA, ALERTA, NA, INFO = "aprovado", "reprovado", "alerta", "nao_aplicavel", "info"


# ---------- checagens (id -> função(ctx) -> (status, evidência)) ----------
def c_https(ctx):
    if ctx.url.startswith("https://") and ctx.principal.status:
        return OK, f"página inicial em HTTPS (status {ctx.principal.status})"
    if ctx.local:
        return ALERTA, "alvo local em HTTP; em produção tem que ser HTTPS"
    return FALHA, f"página inicial fora de HTTPS: {ctx.url}"


def c_http_redirect(ctx):
    if ctx.local:
        return NA, "laboratório local, sem redirect HTTP pra conferir"
    p = urllib.parse.urlparse(ctx.url)
    url_http = urllib.parse.urlunparse(("http", p.netloc, "/", "", "", ""))
    r = ctx.buscar(url_http, seguir_redirect=False)
    destino = r.header("location") or ""
    if r.status in (301, 302, 307, 308) and destino.startswith("https://"):
        return OK, f"http responde {r.status} pra {_ev(destino, 90)}"
    if r.status == 0:
        return ALERTA, f"HTTP não respondeu ({_ev(r.erro)}); confira se a porta 80 está fechada de propósito"
    return FALHA, f"http respondeu {r.status} sem redirecionar pra HTTPS"


def c_tls_versao(ctx):
    if not ctx.cert:
        return NA, "alvo sem HTTPS, nada de TLS pra medir"
    v = ctx.cert.get("versao_tls")
    if v in ("TLSv1.2", "TLSv1.3"):
        return OK, f"negociado {v}"
    return FALHA, f"versão negociada: {v or ctx.cert.get('erro')}"


def c_cert_valido(ctx):
    if not ctx.cert:
        return NA, "alvo sem HTTPS"
    if ctx.cert["valido"]:
        return OK, "cadeia confiável e nome confere com o host"
    return FALHA, f"erro de certificado: {_ev(ctx.cert.get('erro'))}"


def c_cert_prazo(ctx):
    if not ctx.cert or not ctx.cert.get("vence"):
        return NA, "sem certificado válido pra medir prazo"
    try:
        vence = datetime.strptime(ctx.cert["vence"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return ALERTA, f"não consegui ler a validade: {ctx.cert['vence']}"
    dias = (vence - datetime.now(timezone.utc)).days
    if dias >= 30:
        return OK, f"vence em {dias} dias ({vence.date()})"
    if dias >= 0:
        return ALERTA, f"vence em só {dias} dias ({vence.date()}); renova logo, mano"
    return FALHA, f"certificado vencido há {-dias} dias"


def _hsts(ctx):
    return ctx.principal.header("strict-transport-security")


def c_hsts(ctx):
    if not ctx.url.startswith("https://"):
        return NA, "HSTS só faz sentido sobre HTTPS"
    v = _hsts(ctx)
    return (OK, _ev(v)) if v else (FALHA, "sem Strict-Transport-Security na resposta")


def c_hsts_duracao(ctx):
    v = _hsts(ctx)
    if not v:
        return NA, "sem HSTS pra medir duração"
    m = re.search(r"max-age\s*=\s*(\d+)", v, re.I)
    idade = int(m.group(1)) if m else 0
    if idade >= 15552000:
        return OK, f"max-age={idade} ({idade // 86400} dias)"
    return ALERTA, f"max-age={idade} ({idade // 86400} dias), abaixo dos 180 recomendados"


def c_hsts_sub(ctx):
    v = _hsts(ctx)
    if not v:
        return NA, "sem HSTS"
    if "includesubdomains" in v.lower():
        extra = " + preload" if "preload" in v.lower() else ""
        return OK, f"includeSubDomains presente{extra}"
    return ALERTA, "sem includeSubDomains; subdomínio fica fora da proteção"


def _csp(ctx):
    return ctx.principal.header("content-security-policy")


def c_csp(ctx):
    v = _csp(ctx)
    if v:
        return OK, _ev(v, 160)
    if ctx.principal.header("content-security-policy-report-only"):
        return ALERTA, "CSP só em report-only: observa, mas não bloqueia nada"
    return FALHA, "sem Content-Security-Policy na resposta"


def _diretiva_csp(csp, nome):
    for parte in (csp or "").split(";"):
        tokens = parte.strip().split()
        if tokens and tokens[0].lower() == nome:
            return tokens[1:]
    return None


def c_csp_inline(ctx):
    csp = _csp(ctx)
    if not csp:
        return NA, "sem CSP pra avaliar"
    script = _diretiva_csp(csp, "script-src") or _diretiva_csp(csp, "default-src") or []
    if "'unsafe-inline'" in script:
        return FALHA, f"script-src com 'unsafe-inline': {_ev(' '.join(script), 120)}"
    return OK, "script sem 'unsafe-inline'"


def c_csp_eval(ctx):
    csp = _csp(ctx)
    if not csp:
        return NA, "sem CSP pra avaliar"
    script = _diretiva_csp(csp, "script-src") or _diretiva_csp(csp, "default-src") or []
    problemas = [t for t in script if t in ("'unsafe-eval'", "*")]
    if problemas:
        return FALHA, f"script-src contém {' e '.join(problemas)}"
    return OK, "sem 'unsafe-eval' nem coringa em script"


def _header_simples(nome, esperado=None):
    def checar(ctx):
        v = ctx.principal.header(nome)
        if not v:
            return FALHA, f"sem {nome} na resposta"
        if esperado and esperado.lower() not in v.lower():
            return ALERTA, f"{nome}: {_ev(v, 100)} (esperado conter '{esperado}')"
        return OK, f"{nome}: {_ev(v, 120)}"
    return checar


def c_clickjack(ctx):
    xfo = ctx.principal.header("x-frame-options")
    if xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        return OK, f"X-Frame-Options: {xfo}"
    ancestrais = _diretiva_csp(_csp(ctx), "frame-ancestors")
    if ancestrais:
        return OK, f"frame-ancestors {' '.join(ancestrais)}"
    if xfo:
        return ALERTA, f"X-Frame-Options com valor fraco: {_ev(xfo, 80)}"
    return FALHA, "nem X-Frame-Options nem frame-ancestors; página pode ser embutida em iframe alheio"


def c_cache(ctx):
    v = ctx.principal.header("cache-control")
    if v:
        return OK, f"Cache-Control: {_ev(v, 100)}"
    return ALERTA, "HTML sem Cache-Control; cache de proxy/navegador decide sozinho"


def c_charset(ctx):
    v = ctx.principal.header("content-type") or ""
    if "charset=" in v.lower():
        return OK, _ev(v, 90)
    return ALERTA, f"Content-Type sem charset: {_ev(v, 90) or '(ausente)'}"


def c_versao_exposta(ctx):
    achados = []
    for nome in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = ctx.principal.header(nome)
        if v and re.search(r"\d+\.\d+", v):
            achados.append(f"{nome}: {v}")
    if achados:
        return ALERTA, _ev("; ".join(achados), 160)
    return OK, "nenhum cabeçalho entregando versão de servidor/framework"


def _cookies(ctx):
    return ctx.principal.todos("set-cookie")


def _cookie_flag(flag):
    def checar(ctx):
        cookies = _cookies(ctx)
        if not cookies:
            return NA, "página inicial não emite cookie"
        sem = [c.split("=")[0] for c in cookies
               if not re.search(r";\s*" + flag + r"(\s|=|;|$)", c, re.I)]
        if sem:
            return FALHA, f"sem {flag}: {', '.join(sem[:5])}"
        return OK, f"{len(cookies)} cookie(s), todos com {flag}"
    return checar


def c_cookie_samesite(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return NA, "página inicial não emite cookie"
    fracos = []
    for c in cookies:
        m = re.search(r"samesite\s*=\s*(\w+)", c, re.I)
        if not m or m.group(1).lower() == "none":
            fracos.append(c.split("=")[0])
    if fracos:
        return ALERTA, f"SameSite ausente ou None em: {', '.join(fracos[:5])}"
    return OK, "cookies com SameSite Lax/Strict"


def c_cookie_prefixo(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return NA, "página inicial não emite cookie"
    sessao = [c for c in cookies if re.search(r"sess|auth|token|login", c.split("=")[0], re.I)]
    if not sessao:
        return INFO, "nenhum cookie com cara de sessão na página inicial"
    if any(c.startswith("__Host-") for c in sessao):
        return OK, "cookie de sessão com prefixo __Host-"
    return ALERTA, f"cookie de sessão sem __Host-: {sessao[0].split('=')[0]}"


def c_cookie_validade(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return NA, "página inicial não emite cookie"
    for c in cookies:
        m = re.search(r"max-age\s*=\s*(\d+)", c, re.I)
        if m and int(m.group(1)) > 366 * 86400:
            return ALERTA, f"{c.split('=')[0]} vale {int(m.group(1)) // 86400} dias; sessão eterna, mano"
    return OK, "nenhum cookie com validade absurda (>1 ano)"


def c_cookie_escopo(ctx):
    cookies = _cookies(ctx)
    if not cookies:
        return NA, "página inicial não emite cookie"
    amplos = [c.split("=")[0] for c in cookies if re.search(r";\s*domain\s*=", c, re.I)]
    if amplos:
        return ALERTA, f"Domain= explícito (escopo amplo) em: {', '.join(amplos[:5])}"
    return OK, "cookies presos ao host que emitiu (sem Domain=)"


ORIGEM_TESTE = "https://qa-tester-origem-externa.invalid"


def _resposta_cors(ctx):
    return ctx.caminho(urllib.parse.urlparse(ctx.principal.url_final or ctx.url).path or "/",
                       headers_extra={"Origin": ORIGEM_TESTE})


def c_cors_wildcard(ctx):
    r = _resposta_cors(ctx)
    acao = r.header("access-control-allow-origin")
    if acao == "*":
        return ALERTA, "Access-Control-Allow-Origin: * (qualquer site lê a resposta)"
    return OK, f"Allow-Origin: {_ev(acao, 80) if acao else '(ausente, padrão fechado)'}"


def c_cors_credenciais(ctx):
    r = _resposta_cors(ctx)
    acao = r.header("access-control-allow-origin")
    cred = (r.header("access-control-allow-credentials") or "").lower() == "true"
    if cred and acao in ("*", ORIGEM_TESTE):
        return FALHA, f"credenciais liberadas pra origem {'coringa' if acao == '*' else 'externa refletida'}"
    return OK, "sem combinação perigosa de CORS com credenciais"


def c_cors_refletida(ctx):
    r = _resposta_cors(ctx)
    acao = r.header("access-control-allow-origin")
    if acao == ORIGEM_TESTE:
        return FALHA, "servidor refletiu a origem externa de teste sem conferir lista branca"
    return OK, "origem externa de teste não foi refletida"


def _options(ctx):
    caminho = urllib.parse.urlparse(ctx.principal.url_final or ctx.url).path or "/"
    return ctx.caminho(caminho, metodo="OPTIONS")


def _metodos(ctx):
    r = _options(ctx)
    allow = r.header("allow") or r.header("access-control-allow-methods") or ""
    return {m.strip().upper() for m in allow.split(",") if m.strip()}, r


def c_metodos_perigosos(ctx):
    metodos, r = _metodos(ctx)
    perigosos = metodos & {"TRACE", "CONNECT"}
    if perigosos:
        return FALHA, f"OPTIONS anuncia {', '.join(sorted(perigosos))}"
    return OK, f"métodos anunciados: {', '.join(sorted(metodos)) or '(nenhum)'} (OPTIONS {r.status})"


def c_metodos_escrita(ctx):
    metodos, _ = _metodos(ctx)
    escrita = metodos & {"PUT", "DELETE", "PATCH"}
    if escrita:
        return ALERTA, f"página inicial anuncia {', '.join(sorted(escrita))}; confere a autorização deles"
    return OK, "nenhum método de escrita anunciado na página inicial"


def c_allow_exposto(ctx):
    metodos, _ = _metodos(ctx)
    if len(metodos) > 6:
        return ALERTA, f"Allow lista {len(metodos)} métodos: {', '.join(sorted(metodos))}"
    return OK, f"Allow enxuto ({len(metodos)} método(s))"


def _caminho_sensivel(caminhos, assinatura=None, rotulo="arquivo"):
    """Sonda caminho sensível sem guardar conteúdo: só status/tipo/tamanho."""
    def checar(ctx):
        for caminho in caminhos:
            r = ctx.caminho(caminho)
            if r.status == 200 and r.corpo:
                if assinatura and not re.search(assinatura, r.corpo, re.I):
                    continue
                tipo = r.header("content-type") or "?"
                return FALHA, (f"{caminho} respondeu 200 ({_ev(tipo, 50)}, "
                               f"{len(r.corpo)} bytes lidos; conteúdo NÃO guardado)")
        return OK, f"{rotulo} não acessível ({', '.join(caminhos)} → sem 200 válido)"
    return checar


def c_listagem(ctx):
    if re.search(r"<title>Index of /|Index of /</", ctx.principal.corpo, re.I):
        return FALHA, "página inicial é uma listagem de diretório"
    return OK, "sem assinatura de listagem de diretório"


ASSINATURAS_TRACE = r"Traceback \(most recent call last\)|at [\w.$]+\([\w.]+:\d+\)|"
ASSINATURAS_TRACE += r"Fatal error:|Warning: .* in /|Stack trace:|NullReferenceException|"
ASSINATURAS_TRACE += r"org\.springframework|django\.core\.exceptions|Whoops, looks like something went wrong"
ASSINATURAS_SQL = r"SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR|SQLite3::|"
ASSINATURAS_SQL += r"Microsoft OLE DB|Unclosed quotation mark|pg_query\(\)|mysql_fetch"


def _corpo_erro(ctx):
    return ctx.caminho("/qa-tester-rota-que-nao-existe-404")


def c_stack_trace(ctx):
    for rotulo, corpo in (("página inicial", ctx.principal.corpo), ("página de erro", _corpo_erro(ctx).corpo)):
        m = re.search(ASSINATURAS_TRACE, corpo, re.I)
        if m:
            return FALHA, f"assinatura de stack trace na {rotulo}: {_ev(m.group(0), 80)}"
    return OK, "sem stack trace na página inicial nem no erro 404"


def c_erro_sql(ctx):
    for rotulo, corpo in (("página inicial", ctx.principal.corpo), ("página de erro", _corpo_erro(ctx).corpo)):
        m = re.search(ASSINATURAS_SQL, corpo, re.I)
        if m:
            return FALHA, f"erro de banco vazando na {rotulo}: {_ev(m.group(0), 80)}"
    return OK, "sem mensagem de erro de banco nas respostas coletadas"


def c_admin(ctx):
    r = ctx.caminho("/admin")
    if r.status == 200:
        return ALERTA, "/admin responde 200 sem login prévio; confere autenticação/MFA e restrição de IP"
    return OK, f"/admin respondeu {r.status} (não aberto de cara)"


def c_swagger(ctx):
    for caminho in ("/openapi.json", "/swagger-ui/", "/api-docs"):
        r = ctx.caminho(caminho)
        if r.status == 200 and re.search(r"openapi|swagger", r.corpo, re.I):
            return ALERTA, f"documentação de API pública em {caminho}; confere se é intencional"
    return OK, "nenhuma documentação de API pública encontrada nos caminhos comuns"


def c_robots(ctx):
    r = ctx.caminho("/robots.txt")
    if r.status != 200:
        return INFO, f"sem robots.txt (status {r.status})"
    sensiveis = re.findall(r"(?im)^\s*Disallow:\s*(/(?:admin|interno|backup|config|private|api/internal)\S*)",
                           r.corpo)
    if sensiveis:
        return ALERTA, f"robots.txt anuncia caminho sensível: {', '.join(sensiveis[:4])}"
    return OK, "robots.txt presente sem anunciar caminho sensível"


def c_security_txt(ctx):
    r = ctx.caminho("/.well-known/security.txt")
    if r.status == 200 and re.search(r"(?im)^Contact:", r.corpo):
        return OK, "security.txt publicado com contato"
    return ALERTA, "sem /.well-known/security.txt com Contact: (canal pra reportar falha)"


def _html(ctx):
    return ctx.principal.corpo


def c_mixed(ctx):
    if not ctx.url.startswith("https://"):
        return NA, "página fora de HTTPS; conteúdo misto não se aplica"
    achados = re.findall(r"""(?:src|href)\s*=\s*["']http://[^"']+""", _html(ctx), re.I)
    if achados:
        return FALHA, f"{len(achados)} recurso(s) http em página https, ex.: {_ev(achados[0], 90)}"
    return OK, "nenhum recurso http:// embutido na página"


def c_sri(ctx):
    scripts = re.findall(r"<script[^>]+src\s*=\s*[\"'](https?://[^\"']+)[\"'][^>]*>", _html(ctx), re.I)
    externos = [s for s in scripts if urllib.parse.urlparse(s).hostname != ctx.host]
    if not externos:
        return OK, "nenhum script de terceiro na página inicial"
    tags = re.findall(r"<script[^>]+>", _html(ctx), re.I)
    sem_sri = [t for t in tags if "integrity=" not in t.lower()
               and re.search(r"src\s*=\s*[\"']https?://", t, re.I)
               and urllib.parse.urlparse(re.search(r"src\s*=\s*[\"']([^\"']+)", t, re.I).group(1)).hostname != ctx.host]
    if sem_sri:
        return ALERTA, f"{len(sem_sri)} script(s) de terceiro sem SRI, ex.: {_ev(externos[0], 80)}"
    return OK, "scripts de terceiro com SRI"


def c_blank(ctx):
    links = re.findall(r"<a[^>]+target\s*=\s*[\"']_blank[\"'][^>]*>", _html(ctx), re.I)
    if not links:
        return OK, "nenhum target=_blank na página inicial"
    sem = [l for l in links if "noopener" not in l.lower()]
    if sem:
        return ALERTA, f"{len(sem)} de {len(links)} link(s) _blank sem rel=noopener"
    return OK, f"{len(links)} link(s) _blank, todos com noopener"


def _forms(ctx):
    return re.findall(r"<form[^>]*>.*?</form>", _html(ctx), re.I | re.S)


def c_form_https(ctx):
    forms = _forms(ctx)
    if not forms:
        return INFO, "nenhum formulário na página inicial"
    ruins = [f for f in forms if re.search(r"action\s*=\s*[\"']http://", f, re.I)]
    if ruins:
        return FALHA, "formulário com action http:// (dado legível na rede)"
    return OK, f"{len(forms)} formulário(s), nenhum enviando pra http://"


def c_form_csrf(ctx):
    posts = [f for f in _forms(ctx) if re.search(r"method\s*=\s*[\"']?post", f, re.I)]
    if not posts:
        return INFO, "nenhum formulário POST na página inicial"
    sem_token = [f for f in posts if not re.search(
        r"name\s*=\s*[\"'][^\"']*(csrf|_token|authenticity)[^\"']*[\"']", f, re.I)]
    if sem_token:
        return ALERTA, f"{len(sem_token)} de {len(posts)} POST sem campo anti-CSRF visível (confere SameSite/framework)"
    return OK, "formulários POST com token anti-CSRF"


def _campos_senha(ctx):
    return re.findall(r"<input[^>]+>", _html(ctx), re.I)


def c_senha_autocomplete(ctx):
    senhas = [i for i in _campos_senha(ctx) if re.search(r"type\s*=\s*[\"']password[\"']", i, re.I)]
    if not senhas:
        return INFO, "nenhum campo de senha na página inicial"
    sem = [i for i in senhas if "autocomplete=" not in i.lower()]
    if sem:
        return ALERTA, "campo de senha sem autocomplete=current-password/new-password"
    return OK, "campo de senha com autocomplete declarado"


def c_senha_tipo(ctx):
    suspeitos = [i for i in _campos_senha(ctx)
                 if re.search(r"(name|id|placeholder)\s*=\s*[\"'][^\"']*(senha|password)[^\"']*[\"']", i, re.I)
                 and not re.search(r"type\s*=\s*[\"']password[\"']", i, re.I)]
    if suspeitos:
        return FALHA, f"campo com cara de senha fora de type=password: {_ev(suspeitos[0], 110)}"
    return OK, "nenhum campo de senha disfarçado de texto"


MARCADOR = "qaTester<teste>\"'"


def c_marcador(ctx):
    caminho = urllib.parse.urlparse(ctx.principal.url_final or ctx.url).path or "/"
    r = ctx.caminho(caminho + "?qa_tester=" + urllib.parse.quote(MARCADOR))
    if MARCADOR in r.corpo:
        return ALERTA, "marcador voltou cru no HTML (reflexão sem codificação; triagem, não prova de XSS)"
    if "qaTester" in r.corpo:
        return OK, "marcador refletiu codificado"
    return OK, "marcador não refletiu na resposta"


def c_404(ctx):
    r = _corpo_erro(ctx)
    if r.status == 404:
        return OK, "rota inexistente responde 404 de verdade"
    if r.status in (401, 403):
        return OK, f"rota inexistente responde {r.status} (fechada)"
    return ALERTA, f"rota inexistente respondeu {r.status} (soft-404 confunde monitoramento)"


def c_erro_versao(ctx):
    corpo = _corpo_erro(ctx).corpo
    m = re.search(r"(Apache|nginx|IIS|PHP|Tomcat|Express)/\d+\.\d+", corpo, re.I)
    if m:
        return ALERTA, f"página de erro assina tecnologia com versão: {m.group(0)}"
    return OK, "página de erro sem assinatura de versão"


def c_api_tipo(ctx):
    for caminho in ("/api", "/api/health", "/api/status"):
        r = ctx.caminho(caminho)
        if r.status == 200 and r.corpo.strip().startswith(("{", "[")):
            tipo = (r.header("content-type") or "").lower()
            if "application/json" in tipo:
                return OK, f"{caminho} serve JSON como application/json"
            return ALERTA, f"{caminho} serve JSON como '{_ev(tipo, 60)}'"
    return INFO, "nenhuma rota de API comum respondeu JSON; conferir manualmente a API real"


def c_rate_limit(ctx):
    nomes = ("x-ratelimit-limit", "ratelimit-limit", "retry-after", "x-rate-limit-limit")
    achado = next((n for n in nomes if ctx.principal.header(n)), None)
    if achado:
        return OK, f"{achado}: {ctx.principal.header(achado)}"
    return ALERTA, "sem cabeçalho de rate limit visível (pode existir sem anunciar; conferir no caso manual)"


def c_request_id(ctx):
    for nome in ("x-request-id", "x-correlation-id", "cf-ray", "x-amzn-requestid"):
        v = ctx.principal.header(nome)
        if v:
            return OK, f"{nome}: {_ev(v, 60)}"
    return ALERTA, "sem ID de requisição na resposta; ligar erro do usuário ao log fica difícil"


def c_head(ctx):
    caminho = urllib.parse.urlparse(ctx.principal.url_final or ctx.url).path or "/"
    r = ctx.caminho(caminho, metodo="HEAD")
    if r.status == ctx.principal.status:
        return OK, f"HEAD e GET concordam no status {r.status}"
    return ALERTA, f"HEAD respondeu {r.status} e GET {ctx.principal.status}"


def c_status200(ctx):
    s = ctx.principal.status
    if 200 <= s < 300:
        return OK, f"página inicial respondeu {s} em {ctx.principal.tempo_ms} ms"
    if s == 0:
        return FALHA, f"não consegui abrir a página: {_ev(ctx.principal.erro)}"
    return ALERTA, f"página inicial respondeu {s}"


def c_tempo(ctx):
    t = ctx.principal.tempo_ms
    if t <= 1500:
        return OK, f"primeira resposta em {t} ms"
    if t <= 3000:
        return ALERTA, f"primeira resposta em {t} ms (lento)"
    return FALHA, f"primeira resposta em {t} ms (muito lento)"


def c_compressao(ctx):
    v = ctx.principal.header("content-encoding")
    if v and any(x in v.lower() for x in ("gzip", "br", "deflate", "zstd")):
        return OK, f"Content-Encoding: {v}"
    return ALERTA, "HTML sem compressão na resposta"


def c_tamanho(ctx):
    kb = len(ctx.principal.corpo.encode("utf-8", "ignore")) // 1024
    if kb <= 300:
        return OK, f"HTML inicial com ~{kb} KB"
    return ALERTA, f"HTML inicial com ~{kb} KB; pesado pra primeira resposta"


def c_viewport(ctx):
    if re.search(r"<meta[^>]+name\s*=\s*[\"']viewport[\"']", _html(ctx), re.I):
        return OK, "meta viewport presente"
    return ALERTA, "sem meta viewport; página abre minúscula no celular"


def c_lang_titulo(ctx):
    lang = re.search(r"<html[^>]+lang\s*=\s*[\"']([^\"']+)", _html(ctx), re.I)
    titulo = re.search(r"<title>([^<]{3,})</title>", _html(ctx), re.I)
    if lang and titulo:
        return OK, f"lang={lang.group(1)}, título: {_ev(titulo.group(1), 70)}"
    faltando = [n for n, v in (("lang", lang), ("title", titulo)) if not v]
    return ALERTA, f"faltando: {', '.join(faltando)}"


FUNCOES = {
    "https-ativo": c_https,
    "http-redireciona-https": c_http_redirect,
    "tls-versao-moderna": c_tls_versao,
    "certificado-valido": c_cert_valido,
    "certificado-prazo": c_cert_prazo,
    "hsts-presente": c_hsts,
    "hsts-duracao": c_hsts_duracao,
    "hsts-subdominios": c_hsts_sub,
    "csp-presente": c_csp,
    "csp-sem-unsafe-inline": c_csp_inline,
    "csp-sem-unsafe-eval-wildcard": c_csp_eval,
    "nosniff": _header_simples("x-content-type-options", "nosniff"),
    "anti-clickjack": c_clickjack,
    "referrer-policy": _header_simples("referrer-policy"),
    "permissions-policy": _header_simples("permissions-policy"),
    "coop": _header_simples("cross-origin-opener-policy"),
    "corp": _header_simples("cross-origin-resource-policy"),
    "cache-control-html": c_cache,
    "content-type-charset": c_charset,
    "versao-exposta": c_versao_exposta,
    "cookie-secure": _cookie_flag("secure"),
    "cookie-httponly": _cookie_flag("httponly"),
    "cookie-samesite": c_cookie_samesite,
    "cookie-prefixo-host": c_cookie_prefixo,
    "cookie-validade": c_cookie_validade,
    "cookie-escopo": c_cookie_escopo,
    "cors-wildcard": c_cors_wildcard,
    "cors-credenciais": c_cors_credenciais,
    "cors-origem-refletida": c_cors_refletida,
    "metodos-perigosos": c_metodos_perigosos,
    "metodos-escrita": c_metodos_escrita,
    "allow-exposto": c_allow_exposto,
    "git-exposto": _caminho_sensivel(["/.git/HEAD"], r"ref:\s*refs/", "repositório .git"),
    "env-exposto": _caminho_sensivel(["/.env"], r"^[A-Z0-9_]+\s*=", "arquivo .env"),
    "backup-exposto": _caminho_sensivel(["/backup.zip", "/backup.sql", "/db.sql"], None, "backup"),
    "phpinfo-exposto": _caminho_sensivel(["/phpinfo.php", "/info.php"], r"phpinfo\(\)|PHP Version", "phpinfo"),
    "listagem-diretorio": c_listagem,
    "stack-trace": c_stack_trace,
    "erro-sql": c_erro_sql,
    "admin-acessivel": c_admin,
    "swagger-exposto": c_swagger,
    "robots-sensivel": c_robots,
    "security-txt": c_security_txt,
    "debug-exposto": _caminho_sensivel(["/actuator/env", "/debug"], r"propertySources|DEBUG|trace", "debug/actuator"),
    "mixed-content": c_mixed,
    "scripts-sri": c_sri,
    "links-blank-noopener": c_blank,
    "form-https": c_form_https,
    "form-csrf": c_form_csrf,
    "senha-autocomplete": c_senha_autocomplete,
    "senha-tipo-password": c_senha_tipo,
    "marcador-refletido": c_marcador,
    "pagina-404": c_404,
    "erro-sem-versao": c_erro_versao,
    "api-content-type": c_api_tipo,
    "rate-limit-headers": c_rate_limit,
    "request-id": c_request_id,
    "head-consistente": c_head,
    "status-200": c_status200,
    "tempo-resposta": c_tempo,
    "compressao": c_compressao,
    "tamanho-pagina": c_tamanho,
    "viewport-mobile": c_viewport,
    "lang-titulo": c_lang_titulo,
}

CATALOGO = {c[0]: c for c in CHECAGENS}
assert set(FUNCOES) == set(CATALOGO), (
    f"catálogo e funções divergem: {set(CATALOGO) ^ set(FUNCOES)}")


def executar(url, suite_id, verificado):
    """Roda a suíte e devolve dict com placar, nota e resultados."""
    if suite_id not in SUITES:
        raise AlvoBloqueado(f"Suíte desconhecida: {suite_id}")
    ctx = Contexto(url, verificado)
    resultados = []
    for cid in SUITES[suite_id]["ids"]:
        _, nome, familia, severidade, nivel, owasp, cwe, descricao, correcao = CATALOGO[cid]
        inicio = time.time()
        if nivel == "ativo" and not ctx.verificado:
            status = "bloqueado"
            evidencia = ("sonda ativa travada: falta verificar o token de autorização "
                         "em /.well-known/qa-tester.txt")
        else:
            try:
                status, evidencia = FUNCOES[cid](ctx)
            except Exception as e:  # checagem nunca derruba a execução inteira
                status, evidencia = ALERTA, f"checagem não concluiu ({type(e).__name__}: {_ev(e, 100)})"
        resultados.append({
            "id": cid, "nome": nome, "familia": familia, "severidade": severidade,
            "nivel": nivel, "owasp": owasp, "cwe": cwe, "descricao": descricao,
            "correcao": correcao, "status": status, "evidencia": evidencia,
            "duracao_ms": int((time.time() - inicio) * 1000),
        })
    placar = {s: sum(1 for r in resultados if r["status"] == s)
              for s in (OK, FALHA, ALERTA, NA, INFO, "bloqueado")}
    pontos = total = 0.0
    for r in resultados:
        if r["status"] in (NA, INFO, "bloqueado"):
            continue
        peso = PESO_SEVERIDADE[r["severidade"]]
        total += peso
        pontos += peso * (1 if r["status"] == OK else 0.5 if r["status"] == ALERTA else 0)
    nota = round(100 * pontos / total) if total else 0
    return {
        "url": ctx.url, "url_final": ctx.principal.url_final, "host": ctx.host,
        "local": ctx.local, "verificado": ctx.verificado, "suite": suite_id,
        "placar": placar, "nota": nota,
        "conceito": "A" if nota >= 90 else "B" if nota >= 75 else "C" if nota >= 60
                    else "D" if nota >= 40 else "E",
        "requisicoes": ctx.requisicoes, "resultados": resultados,
    }


def comparar(anterior, atual):
    """Diff entre duas execuções: corrigidos, regressões e novos problemas."""
    antes = {r["id"]: r["status"] for r in anterior["resultados"]}
    corrigidos, regressoes, novos = [], [], []
    for r in atual["resultados"]:
        velho = antes.get(r["id"])
        if velho is None:
            continue
        if velho in (FALHA, ALERTA) and r["status"] == OK:
            corrigidos.append(r["nome"])
        elif velho == OK and r["status"] in (FALHA, ALERTA):
            regressoes.append(r["nome"])
        elif velho == ALERTA and r["status"] == FALHA:
            novos.append(r["nome"])
    return {"corrigidos": corrigidos, "regressoes": regressoes, "pioraram": novos,
            "nota_antes": anterior["nota"], "nota_agora": atual["nota"]}


def verificar_token(url_alvo, token):
    """Lê /.well-known/qa-tester.txt no alvo (1 GET, sem seguir redirect)
    e confere se o token de autorização está lá. Prova de controle."""
    base = urllib.parse.urlparse(url_alvo)
    url_token = urllib.parse.urlunparse(
        (base.scheme, base.netloc, "/.well-known/qa-tester.txt", "", "", ""))
    req = urllib.request.Request(url_token, method="GET")
    req.add_header("User-Agent", UA)
    try:
        with urllib.request.build_opener(_SemRedirect).open(req, timeout=TIMEOUT) as r:
            corpo = r.read(4096).decode("utf-8", errors="replace")
            return r.status == 200 and token in corpo
    except urllib.error.HTTPError:
        return False
