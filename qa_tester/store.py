# -*- coding: utf-8 -*-
"""Banco SQLite do QA Tester: contas, alvos autorizados, execuções,
defeitos, casos manuais e trilha de auditoria. Dados isolados por conta."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    senha_hash TEXT NOT NULL,
    criado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessoes (
    token_hash TEXT PRIMARY KEY,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
    expira_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alvos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
    nome TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    local INTEGER NOT NULL DEFAULT 0,
    tipo_autorizacao TEXT NOT NULL,
    responsavel TEXT NOT NULL,
    escopo TEXT NOT NULL DEFAULT '',
    autorizacao_expira TEXT NOT NULL,
    token_verificacao TEXT NOT NULL,
    verificado_em TEXT,
    criado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS execucoes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
    alvo_id INTEGER NOT NULL REFERENCES alvos(id),
    suite TEXT NOT NULL,
    nota INTEGER NOT NULL,
    conceito TEXT NOT NULL,
    placar TEXT NOT NULL,
    resultados TEXT NOT NULL,
    requisicoes INTEGER NOT NULL,
    criado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS defeitos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
    alvo_id INTEGER REFERENCES alvos(id),
    execucao_id INTEGER REFERENCES execucoes(id),
    checagem_id TEXT,
    titulo TEXT NOT NULL,
    severidade TEXT NOT NULL DEFAULT 'media',
    status TEXT NOT NULL DEFAULT 'aberto',
    descricao TEXT NOT NULL DEFAULT '',
    reproducao TEXT NOT NULL DEFAULT '',
    criado_em TEXT NOT NULL,
    atualizado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS casos_manuais (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
    alvo_id INTEGER NOT NULL REFERENCES alvos(id),
    caso_id TEXT NOT NULL,
    resultado TEXT NOT NULL,
    observacao TEXT NOT NULL DEFAULT '',
    criado_em TEXT NOT NULL,
    UNIQUE(usuario_id, alvo_id, caso_id)
);
CREATE TABLE IF NOT EXISTS auditoria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER,
    evento TEXT NOT NULL,
    detalhe TEXT NOT NULL DEFAULT '',
    criado_em TEXT NOT NULL
);
"""


def agora():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_senha(senha, sal=None):
    sal = sal or secrets.token_hex(16)
    derivado = hashlib.pbkdf2_hmac("sha256", senha.encode(), bytes.fromhex(sal), 240_000)
    return f"pbkdf2${sal}${derivado.hex()}"


def confere_senha(senha, guardado):
    try:
        _, sal, _ = guardado.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_senha(senha, sal), guardado)


class Store:
    def __init__(self, caminho):
        os.makedirs(os.path.dirname(os.path.abspath(caminho)), exist_ok=True)
        self.db = sqlite3.connect(caminho, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SCHEMA)
        self.db.commit()
        import threading
        self._trava = threading.Lock()

    def fechar(self):
        with self._trava:
            self.db.close()

    def _executar(self, sql, params=()):
        with self._trava:
            cur = self.db.execute(sql, params)
            self.db.commit()
            return cur

    def _um(self, sql, params=()):
        with self._trava:
            return self.db.execute(sql, params).fetchone()

    def _todos(self, sql, params=()):
        with self._trava:
            return self.db.execute(sql, params).fetchall()

    # ---- contas e sessão ----
    def criar_usuario(self, nome, email, senha):
        cur = self._executar(
            "INSERT INTO usuarios (nome, email, senha_hash, criado_em) VALUES (?,?,?,?)",
            (nome, email.lower(), hash_senha(senha), agora()))
        return cur.lastrowid

    def usuario_por_email(self, email):
        return self._um("SELECT * FROM usuarios WHERE email = ?", (email.lower(),))

    def criar_sessao(self, usuario_id):
        token = secrets.token_urlsafe(32)
        expira = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat(timespec="seconds")
        self._executar("INSERT INTO sessoes (token_hash, usuario_id, expira_em) VALUES (?,?,?)",
                       (hashlib.sha256(token.encode()).hexdigest(), usuario_id, expira))
        return token

    def usuario_da_sessao(self, token):
        if not token:
            return None
        linha = self._um(
            "SELECT u.* FROM sessoes s JOIN usuarios u ON u.id = s.usuario_id "
            "WHERE s.token_hash = ? AND s.expira_em > ?",
            (hashlib.sha256(token.encode()).hexdigest(), agora()))
        return linha

    def apagar_sessao(self, token):
        if token:
            self._executar("DELETE FROM sessoes WHERE token_hash = ?",
                           (hashlib.sha256(token.encode()).hexdigest(),))

    # ---- auditoria ----
    def auditar(self, usuario_id, evento, detalhe=""):
        self._executar("INSERT INTO auditoria (usuario_id, evento, detalhe, criado_em) VALUES (?,?,?,?)",
                       (usuario_id, evento, detalhe[:400], agora()))

    def auditoria(self, usuario_id, limite=60):
        return [dict(r) for r in self._todos(
            "SELECT evento, detalhe, criado_em FROM auditoria WHERE usuario_id = ? "
            "ORDER BY id DESC LIMIT ?", (usuario_id, limite))]

    # ---- alvos ----
    def criar_alvo(self, usuario_id, dados):
        token = "qa-tester-" + secrets.token_hex(12)
        cur = self._executar(
            "INSERT INTO alvos (usuario_id, nome, url, host, local, tipo_autorizacao, responsavel,"
            " escopo, autorizacao_expira, token_verificacao, verificado_em, criado_em)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (usuario_id, dados["nome"], dados["url"], dados["host"], int(dados["local"]),
             dados["tipo_autorizacao"], dados["responsavel"], dados.get("escopo", ""),
             dados["autorizacao_expira"], token,
             agora() if dados["local"] else None, agora()))
        return self.alvo(usuario_id, cur.lastrowid)

    def alvo(self, usuario_id, alvo_id):
        linha = self._um("SELECT * FROM alvos WHERE id = ? AND usuario_id = ?", (alvo_id, usuario_id))
        return dict(linha) if linha else None

    def alvos(self, usuario_id):
        return [dict(r) for r in self._todos(
            "SELECT * FROM alvos WHERE usuario_id = ? ORDER BY id DESC", (usuario_id,))]

    def marcar_verificado(self, usuario_id, alvo_id):
        self._executar("UPDATE alvos SET verificado_em = ? WHERE id = ? AND usuario_id = ?",
                       (agora(), alvo_id, usuario_id))
        return self.alvo(usuario_id, alvo_id)

    def apagar_alvo(self, usuario_id, alvo_id):
        self._executar("DELETE FROM casos_manuais WHERE alvo_id = ? AND usuario_id = ?", (alvo_id, usuario_id))
        self._executar("DELETE FROM defeitos WHERE alvo_id = ? AND usuario_id = ?", (alvo_id, usuario_id))
        self._executar("DELETE FROM execucoes WHERE alvo_id = ? AND usuario_id = ?", (alvo_id, usuario_id))
        cur = self._executar("DELETE FROM alvos WHERE id = ? AND usuario_id = ?", (alvo_id, usuario_id))
        return cur.rowcount > 0

    # ---- execuções ----
    def salvar_execucao(self, usuario_id, alvo_id, resultado):
        cur = self._executar(
            "INSERT INTO execucoes (usuario_id, alvo_id, suite, nota, conceito, placar, resultados,"
            " requisicoes, criado_em) VALUES (?,?,?,?,?,?,?,?,?)",
            (usuario_id, alvo_id, resultado["suite"], resultado["nota"], resultado["conceito"],
             json.dumps(resultado["placar"]), json.dumps(resultado["resultados"], ensure_ascii=False),
             resultado["requisicoes"], agora()))
        return self.execucao(usuario_id, cur.lastrowid)

    def execucao(self, usuario_id, execucao_id):
        linha = self._um("SELECT * FROM execucoes WHERE id = ? AND usuario_id = ?",
                         (execucao_id, usuario_id))
        return _execucao_dict(linha) if linha else None

    def execucoes(self, usuario_id, alvo_id=None, limite=50):
        if alvo_id:
            linhas = self._todos(
                "SELECT * FROM execucoes WHERE usuario_id = ? AND alvo_id = ? ORDER BY id DESC LIMIT ?",
                (usuario_id, alvo_id, limite))
        else:
            linhas = self._todos(
                "SELECT * FROM execucoes WHERE usuario_id = ? ORDER BY id DESC LIMIT ?",
                (usuario_id, limite))
        return [_execucao_dict(r) for r in linhas]

    # ---- defeitos ----
    def criar_defeito(self, usuario_id, dados):
        cur = self._executar(
            "INSERT INTO defeitos (usuario_id, alvo_id, execucao_id, checagem_id, titulo, severidade,"
            " status, descricao, reproducao, criado_em, atualizado_em) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (usuario_id, dados.get("alvo_id"), dados.get("execucao_id"), dados.get("checagem_id"),
             dados["titulo"], dados.get("severidade", "media"), "aberto",
             dados.get("descricao", ""), dados.get("reproducao", ""), agora(), agora()))
        return self.defeito(usuario_id, cur.lastrowid)

    def defeito(self, usuario_id, defeito_id):
        linha = self._um("SELECT * FROM defeitos WHERE id = ? AND usuario_id = ?", (defeito_id, usuario_id))
        return dict(linha) if linha else None

    def defeitos(self, usuario_id):
        return [dict(r) for r in self._todos(
            "SELECT * FROM defeitos WHERE usuario_id = ? ORDER BY id DESC", (usuario_id,))]

    def atualizar_defeito(self, usuario_id, defeito_id, status):
        cur = self._executar(
            "UPDATE defeitos SET status = ?, atualizado_em = ? WHERE id = ? AND usuario_id = ?",
            (status, agora(), defeito_id, usuario_id))
        return self.defeito(usuario_id, defeito_id) if cur.rowcount else None

    # ---- casos manuais ----
    def registrar_caso_manual(self, usuario_id, alvo_id, caso_id, resultado, observacao):
        self._executar(
            "INSERT INTO casos_manuais (usuario_id, alvo_id, caso_id, resultado, observacao, criado_em)"
            " VALUES (?,?,?,?,?,?) ON CONFLICT(usuario_id, alvo_id, caso_id)"
            " DO UPDATE SET resultado = excluded.resultado, observacao = excluded.observacao,"
            " criado_em = excluded.criado_em",
            (usuario_id, alvo_id, caso_id, resultado, observacao, agora()))

    def casos_manuais(self, usuario_id, alvo_id):
        return {r["caso_id"]: dict(r) for r in self._todos(
            "SELECT * FROM casos_manuais WHERE usuario_id = ? AND alvo_id = ?", (usuario_id, alvo_id))}


def _execucao_dict(linha):
    d = dict(linha)
    d["placar"] = json.loads(d["placar"])
    d["resultados"] = json.loads(d["resultados"])
    return d
