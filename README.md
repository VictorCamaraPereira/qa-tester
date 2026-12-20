# QA Tester — bancada de testes de segurança

Sistema de QA de segurança que eu montei pra testar **só sistema meu ou com autorização do dono**.
Não é scanner solto apontando pra qualquer site, tá ligado? É a bancada inteira do testador:
cadastra o alvo com autorização, prova o controle, roda a bateria, guarda a evidência,
abre o defeito, corrige, roda a regressão e gera o relatório.

## A trava de autorização

Isso aqui é o coração do projeto, e não é só um aviso na tela:

1. Alvo só cadastra declarando o tipo (próprio, autorizado ou laboratório local),
   quem é o responsável, o escopo e **até quando a autorização vale**. Venceu, não roda.
2. Pra cadastrar tem que digitar a confirmação `AUTORIZO TESTAR <host>`. É a assinatura digital da autorização.
3. Pra liberar a sonda ativa, o dono coloca um token em `/.well-known/qa-tester.txt` no próprio
   site. Sem o token conferido, só roda a suíte passiva (ler a página inicial igual um navegador).
   Laboratório em `localhost` nasce verificado.
4. Bloqueio duro pra IP de metadado de nuvem, URL com senha embutida, hostname público resolvendo
   pra IP privado (anti-SSRF), redirect pra outro host e porta sensível em alvo remoto.
5. Requisição sequencial, com pausa, teto por execução, timeout e User-Agent identificado.
   Só GET/HEAD/OPTIONS: **sem brute force, sem exploração, sem derrubar nada**.
   Se achar arquivo sensível exposto, a evidência guarda status e tamanho — nunca o conteúdo.
6. Tudo fica na trilha de auditoria: quem cadastrou, quem autorizou, o que rodou e quando.

## O que tem dentro

- **64 checagens automáticas** em 8 famílias: transporte/TLS, cabeçalhos, cookies, CORS e métodos,
  exposição de informação, formulários e conteúdo, erros/API e qualidade básica.
  Cada uma com severidade, referência OWASP/CWE, evidência coletada e como corrigir.
- **24 casos manuais guiados** pro que automação não prova: IDOR, escalação de privilégio,
  logout que invalida sessão, token de reset, upload perigoso, backup que restaura de verdade…
- **6 suítes**: Smoke passiva, Cabeçalhos e TLS, Foco OWASP, API/CORS/erros, Completa e Regressão.
- **Nota 0–100 com conceito**, placar aprovado/reprovado/alerta e comparação com a execução
  anterior (o que corrigiu, o que regrediu).
- **Defeitos** com severidade, passos de reprodução e fluxo aberto → corrigindo → reteste → fechado.
  Checagem reprovada vira defeito com um clique.
- **Relatório** em HTML imprimível, JSON e CSV.
- **Conta com login** (senha só como hash PBKDF2, sessão HttpOnly), dados isolados por conta.

## Versão publicada

No ar com a trava apertada: nenhuma suíte roda sem o token de verificação
conferido em `/.well-known/qa-tester.txt` no alvo — nem a passiva.
Laboratório/localhost só na versão rodando na tua máquina, e a publicada
tem limite de 20 execuções por dia por conta. Persistência em Blob privado
da Vercel (SQLite sincronizado), sem segredo no código.

## Como rodar

Precisa só de Python 3.10+. Zero dependência, zero `pip install`, mano:

```bash
python run.py          # abre em http://127.0.0.1:8765
python run.py 9000     # ou na porta que quiser
```

No Windows dá pra clicar duas vezes no `iniciar.bat`. O banco SQLite fica em `dados/qa-tester.db`,
criado sozinho na primeira execução.

## Testes do próprio sistema

```bash
python -m unittest discover -s testes -v
```

A bateria sobe um alvo de laboratório local e o próprio QA Tester, e confere o catálogo,
a trava de autorização, o motor, contas/isolamento, o fluxo completo e os relatórios.

## Stack e o porquê

- **Python só com biblioteca padrão** (`http.server`, `sqlite3`, `ssl`): QA de verdade vive de
  Python, e rodar em qualquer máquina sem instalar nada vale ouro na hora de demonstrar.
- **SQLite**: conta, alvo, execução, defeito e auditoria num arquivo só.
- **Front HTML/CSS/JS puro** com identidade de console de certificação de segurança:
  sidebar navy, verde-sinal de aprovação, evidência em bloco escuro de auditoria e anel de nota.

## Limites honestos

Checagem automática é triagem, não pentest: marcador refletido não prova XSS, `/admin` respondendo
não prova falha de acesso. Por isso os casos manuais existem. E a conferência anti-SSRF resolve o
DNS antes de conectar, então existe uma janela teórica de DNS rebinding — prefiro registrar isso
a fingir que não existe.
