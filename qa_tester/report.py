# -*- coding: utf-8 -*-
"""Relatório de execução: HTML imprimível, JSON e CSV."""
import csv
import html
import io
import json

ROTULO_STATUS = {
    "aprovado": "APROVADO", "reprovado": "REPROVADO", "alerta": "ALERTA",
    "nao_aplicavel": "N/A", "info": "INFO", "bloqueado": "BLOQUEADO (trava)",
}
COR_STATUS = {
    "aprovado": "#1e7a4c", "reprovado": "#b3261e", "alerta": "#9a6a00",
    "nao_aplicavel": "#666", "info": "#1b2a4a", "bloqueado": "#6a1b9a",
}


def relatorio_json(alvo, execucao):
    return json.dumps({
        "ferramenta": "QA Tester — bancada de testes de segurança",
        "alvo": {k: alvo[k] for k in ("nome", "url", "host", "tipo_autorizacao",
                                      "responsavel", "autorizacao_expira", "verificado_em")},
        "execucao": {k: execucao[k] for k in ("id", "suite", "nota", "conceito",
                                              "placar", "requisicoes", "criado_em")},
        "resultados": execucao["resultados"],
        "aviso": "Triagem automatizada em sistema próprio/autorizado. Não substitui pentest manual.",
    }, ensure_ascii=False, indent=2)


def relatorio_csv(execucao):
    saida = io.StringIO()
    escritor = csv.writer(saida, delimiter=";")
    escritor.writerow(["checagem", "nome", "familia", "severidade", "status",
                       "owasp", "cwe", "evidencia", "correcao"])
    for r in execucao["resultados"]:
        escritor.writerow([r["id"], r["nome"], r["familia"], r["severidade"],
                           ROTULO_STATUS.get(r["status"], r["status"]),
                           r["owasp"], r["cwe"], r["evidencia"], r["correcao"]])
    return saida.getvalue()


def relatorio_html(alvo, execucao):
    linhas = []
    for r in execucao["resultados"]:
        cor = COR_STATUS.get(r["status"], "#333")
        linhas.append(f"""
        <tr>
          <td><strong>{html.escape(r['nome'])}</strong><br><small>{html.escape(r['familia'])} ·
              {html.escape(r['owasp'])} · {html.escape(r['cwe'])}</small></td>
          <td>{html.escape(r['severidade'])}</td>
          <td style="color:{cor};font-weight:700">{ROTULO_STATUS.get(r['status'], r['status'])}</td>
          <td>{html.escape(r['evidencia'])}<br><small>Correção: {html.escape(r['correcao'])}</small></td>
        </tr>""")
    placar = execucao["placar"]
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>QA Tester — relatório de {html.escape(alvo['nome'])}</title>
<style>
  body{{font-family:Georgia,serif;background:#f7f3e8;color:#1b2a4a;margin:40px auto;max-width:980px;padding:0 20px}}
  h1{{font-size:28px;border-bottom:3px double #1b2a4a;padding-bottom:10px}}
  .ficha{{background:#fffdf6;border:1.5px solid #1b2a4a;padding:16px 20px;margin:18px 0}}
  .nota{{font-size:52px;font-weight:700}}
  table{{width:100%;border-collapse:collapse;background:#fffdf6;font-size:14px}}
  th,td{{border:1px solid #c9c2ab;padding:8px 10px;text-align:left;vertical-align:top}}
  th{{background:#1b2a4a;color:#f7f3e8}}
  small{{color:#555}}
  @media print{{body{{background:#fff}}}}
</style></head><body>
<h1>QA Tester — relatório de testes de segurança</h1>
<div class="ficha">
  <p><strong>Alvo:</strong> {html.escape(alvo['nome'])} ({html.escape(alvo['url'])})<br>
  <strong>Autorização:</strong> {html.escape(alvo['tipo_autorizacao'])} · responsável
  {html.escape(alvo['responsavel'])} · válida até {html.escape(alvo['autorizacao_expira'])} ·
  verificação: {html.escape(alvo['verificado_em'] or 'não verificada (só suíte passiva)')}<br>
  <strong>Execução:</strong> #{execucao['id']} · suíte {html.escape(execucao['suite'])} ·
  {html.escape(execucao['criado_em'])} · {execucao['requisicoes']} requisições</p>
  <p><span class="nota">{execucao['nota']}</span> / 100 · conceito {html.escape(execucao['conceito'])} ·
  {placar.get('aprovado', 0)} aprovados · {placar.get('reprovado', 0)} reprovados ·
  {placar.get('alerta', 0)} alertas · {placar.get('bloqueado', 0)} bloqueados pela trava</p>
</div>
<table><thead><tr><th>Checagem</th><th>Severidade</th><th>Resultado</th><th>Evidência e correção</th></tr></thead>
<tbody>{''.join(linhas)}</tbody></table>
<p><small>Triagem automatizada executada somente em sistema próprio ou com autorização do dono.
Não substitui teste de intrusão manual. Evidências de arquivos sensíveis são registradas sem o conteúdo.</small></p>
</body></html>"""
