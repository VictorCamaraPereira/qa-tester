# -*- coding: utf-8 -*-
"""Entrada serverless (Vercel) do QA Tester — modo público seguro.

Mesmo servidor da versão local, com duas diferenças:
1. QA_TESTER_MODO_PUBLICO ligado pela presença do ambiente Vercel:
   nenhuma suíte roda sem token de verificação conferido no alvo,
   laboratório/localhost não cadastra e há limite diário de execuções.
2. Persistência: o SQLite vive em /tmp e é sincronizado com um Blob
   privado (BLOB_READ_WRITE_TOKEN injetado ao conectar o store).
   Sem token, cai pra /tmp efêmero — documentado, sem fingir que salva.
"""
import os
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qa_tester.server import Manipulador  # noqa: E402
from qa_tester.store import Store  # noqa: E402

BANCO_TMP = "/tmp/qa-tester.db"
BLOB_PATH = os.environ.get("QA_TESTER_BLOB_PATH", "qa-tester/banco.db")
_trava = threading.Lock()
_estado = {"etag": None, "pronto": False}


def _tem_blob():
    return bool(os.environ.get("BLOB_READ_WRITE_TOKEN"))


def _blob():
    from vercel.blob import sync as blob_sync
    return blob_sync


def _baixar():
    """Baixa o SQLite do Blob privado se o etag mudou. Retorna etag atual."""
    blob = _blob()
    try:
        meta = blob.head_blob(BLOB_PATH)
    except Exception as exc:
        if getattr(exc, "status_code", None) == 404 or exc.__class__.__name__ == "BlobNotFoundError":
            return None
        raise
    if meta.etag == _estado["etag"] and os.path.exists(BANCO_TMP):
        return meta.etag
    sep = "&" if "?" in meta.url else "?"
    resultado = blob.get_blob(f"{meta.url}{sep}cache=0", access="private")
    corpo = resultado.body
    if isinstance(corpo, str):
        corpo = corpo.encode("utf-8")
    with open(BANCO_TMP, "wb") as f:
        f.write(corpo)
    return meta.etag


def _preparar():
    with _trava:
        if _tem_blob():
            etag = _baixar()
            if etag != _estado["etag"] or not _estado["pronto"]:
                Manipulador.store = Store(BANCO_TMP)
                _estado["etag"] = etag
        elif not _estado["pronto"]:
            Manipulador.store = Store(BANCO_TMP)
        _estado["pronto"] = True


def _sincronizar():
    if not _tem_blob():
        return
    with _trava:
        try:
            with open(BANCO_TMP, "rb") as f:
                dados = f.read()
        except OSError:
            return
        token = os.environ["BLOB_READ_WRITE_TOKEN"]
        url = ("https://vercel.com/api/blob?pathname="
               + urllib.parse.quote(BLOB_PATH, safe=""))
        headers = {
            "Authorization": f"Bearer {token}",
            "x-api-version": "12",
            "x-vercel-blob-access": "private",
            "x-add-random-suffix": "0",
            "x-allow-overwrite": "1",
            "x-content-type": "application/octet-stream",
            "x-cache-control-max-age": "0",
            "Content-Type": "application/octet-stream",
        }
        if _estado["etag"] is not None:
            headers["x-if-match"] = _estado["etag"]
        req = urllib.request.Request(url, data=dados, headers=headers, method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp.read()
            _estado["etag"] = _baixar_etag()
        except urllib.error.HTTPError:
            # Conflito de escrita simultânea ou falha do Blob: força
            # recarregar do estado canônico na próxima requisição.
            _estado["etag"] = object()
            _estado["pronto"] = False


def _baixar_etag():
    try:
        return _blob().head_blob(BLOB_PATH).etag
    except Exception:
        return None


class handler(Manipulador):
    def do_GET(self):
        _preparar()
        super().do_GET()

    def do_POST(self):
        _preparar()
        super().do_POST()
        _sincronizar()

    def do_PATCH(self):
        _preparar()
        super().do_PATCH()
        _sincronizar()

    def do_DELETE(self):
        _preparar()
        super().do_DELETE()
        _sincronizar()

    def do_HEAD(self):
        _preparar()
        super().do_GET()
