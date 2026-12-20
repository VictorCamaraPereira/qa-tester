# QA Tester — Bancada de Testes de Segurança

**Status:** construído em 20/12/2026, copiado pra `Projetos-Victor\QA-Tester` no PC, front aprovado e **publicado** em https://victor-qa-tester.vercel.app (modo público seguro) e no portfólio. GitHub pendente de criação do repo `qa-tester` (403 da integração). Bateria própria: 28 testes passando. Dogfood: rodou a suíte completa contra ele mesmo e tirou nota 95/100 (A), 40 aprovados, 0 reprovados, 5 alertas.
**Responsável:** Victor
**Frente:** portfólio segurança — QA de segurança / AppSec (depois dos 25 projetos)
**Pasta:** `Projetos-Victor\QA-Tester` no PC (cópia local) + build em `workspace/proactivity/projetos-portfolio/builds/qa-tester`

## O que é, na moral
Não é "mais um scanner". Scanner aponta o dedo; **QA Tester é a bancada inteira do testador**:
planeja o teste, prova que tem autorização, executa a suíte, guarda a evidência, abre o defeito,
retesta na regressão e gera o relatório. É o ciclo de QA de verdade aplicado a segurança, tá ligado?

Diferença pro Scanner de Vulnerabilidades (projeto 04): lá é análise rápida de um site com nota.
Aqui tem conta, alvo cadastrado com autorização travada, biblioteca de casos (automáticos + manuais),
execuções comparáveis, defeitos com fluxo de status e trilha de auditoria.

## Trava de autorização (o coração do sistema)
Só testa sistema **próprio ou com autorização do dono**. Isso não é aviso decorativo, é trava no código:

1. **Cadastro do alvo exige declaração**: tipo (próprio / autorizado por escrito / laboratório local),
   responsável, escopo e **data de validade da autorização**. Venceu, não roda.
2. **Confirmação digitada**: pra cadastrar, tem que digitar `AUTORIZO TESTAR <host>` exatamente.
3. **Prova de controle**: o sistema gera um token e o dono coloca em
   `/.well-known/qa-tester.txt` no alvo. Sem o token conferido, só roda a suíte **passiva**
   (lê os cabeçalhos da página inicial, igual um navegador). Sonda ativa (caminhos sensíveis,
   métodos, marcador de reflexão) só depois da verificação — ou em `localhost` declarado laboratório.
4. **Bloqueios duros**: IP de metadado de nuvem, URL com senha embutida, esquema fora de http/https,
   hostname público resolvendo pra IP privado (anti-SSRF), redirecionamento pra outro host
   (para e registra, não segue), portas sensíveis em alvo remoto.
5. **Educação na rede**: requisições sequenciais com pausa, teto de requisições por execução,
   timeout, corpo limitado, User-Agent identificado (`QA-Tester/... (teste autorizado)`),
   só GET/HEAD/OPTIONS — **sem brute force, sem exploração, sem DoS, sem payload destrutivo**.
   Evidência de arquivo sensível é registrada sem guardar o conteúdo (status/tipo/tamanho, redigido).
6. **Auditoria**: cadastro de alvo, verificação, execução, login e defeito ficam registrados com data/hora.

## Biblioteca de testes
- **64 checagens automáticas** em 8 famílias: transporte/TLS, cabeçalhos, cookies, CORS/métodos,
  exposição de informação, formulários/conteúdo, erros/API e qualidade básica (QA funcional).
  Cada uma com severidade, referência OWASP/CWE, evidência coletada e como corrigir.
- **24 casos manuais guiados** (o que automação não prova): força bruta/lockout, IDOR trocando ID,
  escalação de privilégio, logout que invalida sessão, token de reset que expira, upload, etc.
  Cada caso com passos, resultado esperado e registro aprovado/reprovado/N/A com observação.
- **Suítes**: Smoke (passiva), Cabeçalhos & TLS, OWASP (foco Top 10), API & Erros, Completa, Regressão.

## Fluxo de trabalho
Conta (senha com hash PBKDF2, sessão HttpOnly) → cadastra alvo + autorização → verifica token →
escolhe suíte → executa (placar aprovado/reprovado/alerta, nota 0–100 com anel de avaliação) →
reprovou vira **defeito** com um clique (severidade, passos de reprodução, status
aberto → corrigindo → reteste → fechado) → roda regressão e **compara execuções**
(o que corrigiu, o que quebrou de novo) → exporta relatório HTML imprimível / JSON / CSV.

## Stack e por quê
- **Python 3 só com biblioteca padrão** (http.server + sqlite3 + ssl): roda em qualquer máquina
  com `python run.py`, zero `pip install`, zero dependência pra quebrar. QA de verdade vive de
  Python (pytest, automação), então a stack conversa com a vaga, tá ligado?
- **SQLite** local: conta, alvos, execuções, defeitos e auditoria num arquivo só, dados isolados por conta.
- **Front HTML/CSS/JS puro** servido pelo próprio Python, identidade de console de
  certificação de segurança: sidebar navy profundo, verde-sinal de aprovação, workspace
  claro, evidência em bloco escuro de auditoria e anel de nota. Linguagem profissional,
  sem gíria na interface. Nada de futurista genérico, nada parecido com o Mini-SIEM
  (terminal verde) nem com o Scanner (relatório editorial claro).

## Limites honestos
- Checagem automática é **triagem**, não pentest: marcador refletido não prova XSS, caminho
  `/admin` respondendo não prova falha de acesso. Por isso existem os casos manuais.
- Verificação anti-SSRF resolve o DNS antes de conectar; existe janela teórica de DNS rebinding
  (TOCTOU) — registrado aqui em vez de fingir que não existe. Rodando local, o risco prático é baixo.
- Publicar isso na internet muda o jogo (viraria ferramenta de sondagem de terceiros):
  **só publica com decisão explícita do Victor** e, se publicar, o recomendado é manter a trava
  de token obrigatória pra qualquer sonda e avaliar limitar a alvos verificados.

## O que demonstra pra recrutador
QA + segurança juntos: plano de teste, caso de teste, evidência, defeito, regressão, OWASP/CWE,
postura ética com trava técnica (não só discurso) e um sistema completo com conta e histórico.
Serve pra vaga dev júnior, QA e SOC N1 ao mesmo tempo.

## Próximos passos
1. Victor aprova (ou pede ajuste) no front pela foto — **antes de qualquer publicação**
2. Se aprovar: decidir publicação (GitHub/Vercel/portfólio) e o modo da trava no ar
3. Testar contra o próprio portfólio com token de verificação como prova real
