"use strict";
/* QA Tester — front do console de certificação de segurança. */

const app = document.getElementById("app");
const estado = {
  usuario: null, catalogo: null, resumo: null, vista: "bancada",
  alvoSelecionado: null, execucaoAtual: null, comparacao: null,
  filtroStatus: "todos", buscaBiblioteca: "", familiaBiblioteca: "todas",
  registrosManuais: {}, mensagem: null, erro: null,
};

const ROTULO = { aprovado: "Aprovado", reprovado: "Reprovado", alerta: "Alerta",
  nao_aplicavel: "N/A", info: "Info", bloqueado: "Bloqueado" };
const ROTULO_TIPO = { proprio: "Sistema próprio", autorizado: "Autorizado pelo dono",
  laboratorio: "Laboratório local" };
const ROTULO_DEFEITO = { aberto: "Aberto", corrigindo: "Corrigindo", reteste: "Em reteste",
  fechado: "Fechado", aceito: "Risco aceito" };

const ICONE_ESCUDO = `<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"
  stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.6-3 8.4-7 10-4-1.6-7-5.4-7-10V6l7-3z"/>
  <path d="M9 12l2 2 4-4.5"/></svg>`;
const ICONES = {
  bancada: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  alvos: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2" fill="currentColor"/>',
  executar: '<polygon points="6 4 20 12 6 20 6 4" fill="currentColor" stroke="none"/>',
  biblioteca: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V4a2 2 0 0 0-2-2H6.5A2.5 2.5 0 0 0 4 4.5v15z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
  manuais: '<path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>',
  defeitos: '<path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
  auditoria: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/>',
};
function icone(id) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
    stroke-linecap="round" stroke-linejoin="round">${ICONES[id] || ""}</svg>`;
}
function iniciais(nome) {
  return String(nome || "?").trim().split(/\s+/).slice(0, 2)
    .map((parte) => parte[0].toUpperCase()).join("") || "?";
}

function esc(texto) {
  return String(texto ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(caminho, opcoes = {}) {
  const resposta = await fetch(caminho, {
    method: opcoes.method || "GET",
    headers: { "Content-Type": "application/json", "X-QA-Tester": "1" },
    body: opcoes.body ? JSON.stringify(opcoes.body) : undefined,
  });
  const dados = await resposta.json().catch(() => ({}));
  if (!resposta.ok) throw new Error(dados.erro || `Erro ${resposta.status}`);
  return dados;
}

function dataBR(iso) {
  if (!iso) return "—";
  const d = new Date(iso.length === 10 ? iso + "T12:00:00" : iso);
  return isNaN(d) ? iso : d.toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
}
function soDataBR(iso) {
  if (!iso) return "—";
  const d = new Date(iso.length === 10 ? iso + "T12:00:00" : iso);
  return isNaN(d) ? iso : d.toLocaleDateString("pt-BR");
}
function carimbo(status) {
  return `<span class="carimbo ${esc(status)}">${esc(ROTULO[status] || status)}</span>`;
}
const ROTULO_SEVERIDADE = { critica: "crítica", alta: "alta", media: "média", baixa: "baixa" };
function etiquetaSeveridade(sev) { return `<span class="etiqueta ${esc(sev)}">${esc(ROTULO_SEVERIDADE[sev] || sev)}</span>`; }
function classeBarra(nota) { return nota >= 75 ? "" : nota >= 50 ? "media" : "ruim"; }

function avisos() {
  return `${estado.erro ? `<div class="erro-caixa">${esc(estado.erro)}</div>` : ""}
          ${estado.mensagem ? `<div class="ok-caixa">${esc(estado.mensagem)}</div>` : ""}`;
}
function limparAvisos() { estado.erro = null; estado.mensagem = null; }

/* ================= login ================= */
let modoCadastro = false;
function telaLogin() {
  app.innerHTML = `
  <div class="login-tela">
    <section class="login-marca">
      <div class="marca"><div class="marca-icone">${ICONE_ESCUDO}</div>
        <div><div class="logo"><span class="qa">QA</span> Tester</div>
        <div class="logo-sub">Console de testes de segurança</div></div></div>
      <h1>Qualidade e segurança, <em>provadas</em> — não presumidas.</h1>
      <p class="lede">Plano de teste, execução automatizada, evidência registrada,
        defeito rastreado e regressão comparável. O ciclo completo de QA aplicado
        à segurança da aplicação.</p>
      <div class="login-numeros">
        <div class="num"><b>64</b><span>checagens automáticas de segurança</span></div>
        <div class="num"><b>24</b><span>casos manuais guiados</span></div>
        <div class="num"><b>OWASP</b><span>mapeamento OWASP Top 10 e CWE</span></div>
      </div>
      <div class="login-trava"><strong>Trava de autorização.</strong> Só sistemas próprios
        ou com autorização do dono, provada por token de controle. Sem autorização
        verificada, nenhuma sonda ativa é executada.</div>
    </section>
    <section class="login-lado">
    <div class="login-ficha">
      <h2>${modoCadastro ? "Criar conta" : "Acessar o console"}</h2>
      <p class="sub">${modoCadastro
        ? "Cadastre-se para montar sua bancada de testes autorizados."
        : "Entre para executar testes, revisar evidências e acompanhar defeitos."}</p>
      <div class="login-cartao">
      ${avisos()}
      <form id="form-login">
        ${modoCadastro ? `<div class="campo"><label for="nome">Seu nome</label>
          <input id="nome" autocomplete="name" required></div>` : ""}
        <div class="campo"><label for="email">E-mail</label>
          <input id="email" type="email" autocomplete="email" required></div>
        <div class="campo"><label for="senha">Senha</label>
          <input id="senha" type="password" autocomplete="${modoCadastro ? "new-password" : "current-password"}"
            required minlength="8">
          ${modoCadastro ? `<div class="dica">Pelo menos 8 caracteres. Guardada só como hash, nunca em texto puro.</div>` : ""}</div>
        <button class="botao primario w100" type="submit">
          ${modoCadastro ? "Criar conta" : "Entrar"}</button>
      </form>
      <div class="troca-login">${modoCadastro ? "Já tem conta?" : "Ainda não tem conta?"}
        <button id="trocar" type="button">${modoCadastro ? "Fazer login" : "Criar conta"}</button></div>
      </div>
    </div>
    </section>
  </div>`;
  document.getElementById("trocar").onclick = () => { modoCadastro = !modoCadastro; limparAvisos(); telaLogin(); };
  document.getElementById("form-login").onsubmit = async (ev) => {
    ev.preventDefault(); limparAvisos();
    const corpo = { email: document.getElementById("email").value,
                    senha: document.getElementById("senha").value };
    if (modoCadastro) corpo.nome = document.getElementById("nome").value;
    try {
      const dados = await api(modoCadastro ? "/api/cadastro" : "/api/login",
                              { method: "POST", body: corpo });
      estado.usuario = dados.usuario;
      await carregarTudo();
      desenhar();
    } catch (e) { estado.erro = e.message; telaLogin(); }
  };
}

/* ================= estrutura ================= */
async function carregarTudo() {
  const [catalogo, resumo] = await Promise.all([api("/api/catalogo"), api("/api/resumo")]);
  estado.catalogo = catalogo;
  estado.resumo = resumo;
  if (!estado.alvoSelecionado && resumo.alvos.length) estado.alvoSelecionado = resumo.alvos[0].id;
}

function desenhar() {
  const r = estado.resumo;
  const abas = [
    ["bancada", "Painel de controle", ""],
    ["alvos", "Alvos e autorização", r.alvos.length],
    ["executar", "Executar testes", ""],
    ["biblioteca", "Biblioteca de testes", estado.catalogo.checagens.length + "+" + estado.catalogo.casos_manuais.length],
    ["manuais", "Casos manuais", estado.catalogo.casos_manuais.length],
    ["defeitos", "Defeitos", r.defeitos_abertos],
    ["auditoria", "Auditoria", ""],
  ];
  const vistaAtual = (abas.find(([id]) => id === estado.vista) || abas[0])[1];
  app.innerHTML = `
  <div class="layout">
    <aside class="fichario">
      <div class="marca"><div class="marca-icone">${ICONE_ESCUDO}</div>
        <div><div class="logo"><span class="qa">QA</span> Tester</div>
        <div class="logo-sub">Testes de segurança autorizados</div></div></div>
      <div class="nav-rotulo">Console</div>
      ${abas.map(([id, nome, conta]) => `
        <button class="aba ${estado.vista === id ? "ativa" : ""}" data-vista="${id}">
          ${icone(id)}${nome}${conta !== "" ? `<span class="conta">${conta}</span>` : ""}</button>`).join("")}
      <div class="aviso-trava"><strong>Autorização obrigatória.</strong><br>
        Somente sistemas próprios ou autorizados. Sonda ativa apenas com token verificado.</div>
      <div class="usuario-caixa">
        <div class="avatar">${esc(iniciais(estado.usuario.nome))}</div>
        <div class="quem"><strong>${esc(estado.usuario.nome)}</strong>
          <span>${esc(estado.usuario.email)}</span></div>
        <button class="botao sair mini" id="sair">Sair</button>
      </div>
    </aside>
    <div class="coluna">
      <header class="topo">
        <div class="trilha">QA Tester &nbsp;/&nbsp; <strong>${esc(vistaAtual)}</strong></div>
        <div class="selos"><span class="selo">Só alvo autorizado e verificado</span>
          <span class="selo trava">Trava de autorização ativa</span></div>
      </header>
      <main id="conteudo"></main>
    </div>
  </div>`;
  document.querySelectorAll("[data-vista]").forEach((b) => {
    b.onclick = () => { estado.vista = b.dataset.vista; limparAvisos(); desenhar(); };
  });
  document.getElementById("sair").onclick = async () => {
    await api("/api/logout", { method: "POST", body: {} }).catch(() => {});
    estado.usuario = null; limparAvisos(); telaLogin();
  };
  const vistas = { bancada: vistaBancada, alvos: vistaAlvos, executar: vistaExecutar,
    biblioteca: vistaBiblioteca, manuais: vistaManuais, defeitos: vistaDefeitos,
    auditoria: vistaAuditoria };
  vistas[estado.vista](document.getElementById("conteudo"));
  document.querySelectorAll("[data-largura]").forEach((el) => { el.style.width = el.dataset.largura + "%"; });
  document.querySelectorAll("[data-nota]").forEach((el) => {
    el.style.setProperty("--nota", el.dataset.nota);
  });
}

/* ================= bancada ================= */
function vistaBancada(el) {
  const r = estado.resumo;
  const nomeAlvo = (id) => (r.alvos.find((a) => a.id === id) || {}).nome || "alvo removido";
  el.innerHTML = `
    <h1 class="titulo-pagina">Painel de controle</h1>
    <p class="subtitulo">Visão geral da operação de testes: alvos autorizados,
      última nota de cada sistema, defeitos aguardando correção e execuções recentes.</p>
    ${avisos()}
    <div class="grade">
      <div class="ficha"><div class="rotulo">Alvos autorizados</div>
        <div class="numero-grande">${r.alvos.length}</div>
        <p class="pequeno">${r.alvos.filter((a) => a.verificado).length} com autorização verificada,
        ${r.alvos.filter((a) => !a.verificado).length} só na suíte passiva.</p></div>
      <div class="ficha"><div class="rotulo">Cobertura de testes</div>
        <div class="numero-grande">${r.total_checagens}<span class="fonte22"> + ${r.total_casos_manuais}</span></div>
        <p class="pequeno">checagens automáticas + casos manuais, mapeados em OWASP Top 10 e CWE.</p></div>
      <div class="ficha"><div class="rotulo">Defeitos em aberto</div>
        <div class="numero-grande">${r.defeitos_abertos}</div>
        <p class="pequeno">em aberto, em correção ou aguardando reteste de regressão.</p></div>
    </div>

    <h2>Sistemas e última avaliação</h2>
    ${r.alvos.length ? `<div class="grade">${r.alvos.map((a) => {
      const ultima = r.ultima_nota_por_alvo[String(a.id)];
      return `<div class="ficha"><h3>${esc(a.nome)}</h3>
        <p class="mono pequeno quebra">${esc(a.url)}</p>
        <span class="etiqueta ${a.verificado ? "verificado" : "pendente"}">
          ${a.verificado ? "autorização verificada" : "sem token — só passiva"}</span>
        <span class="etiqueta">${esc(ROTULO_TIPO[a.tipo_autorizacao] || a.tipo_autorizacao)}</span>
        ${ultima ? `<div class="barra ${classeBarra(ultima.nota)}"><div data-largura="${ultima.nota}"></div></div>
          <p class="pequeno">Última nota <strong>${ultima.nota}/100 (${esc(ultima.conceito)})</strong> ·
          suíte ${esc(ultima.suite)} · ${dataBR(ultima.criado_em)}</p>`
        : `<p class="pequeno">Nenhuma execução registrada para este alvo.</p>`}
        <div class="acoes"><button class="botao mini" data-testar="${a.id}">Executar testes</button></div>
      </div>`;
    }).join("")}</div>`
    : `<div class="vazio"><h3>Nenhum alvo cadastrado</h3>
       <p>Cadastre um sistema próprio ou autorizado, prove o controle com o token e execute a suíte.</p>
       <button class="botao primario" id="primeiro-alvo">Cadastrar alvo</button></div>`}

    <h2 class="mt28">Execuções recentes</h2>
    ${r.execucoes_recentes.length ? `<table class="tabela"><thead><tr>
      <th>#</th><th>Alvo</th><th>Suíte</th><th>Nota</th><th>Placar</th><th>Quando</th></tr></thead>
      <tbody>${r.execucoes_recentes.map((e) => `<tr>
        <td class="mono">${e.id}</td><td>${esc(nomeAlvo(e.alvo_id))}</td><td>${esc(e.suite)}</td>
        <td><strong>${e.nota}</strong> (${esc(e.conceito)})</td>
        <td class="pequeno">${e.placar.aprovado || 0} aprov. · ${e.placar.reprovado || 0} reprov. ·
            ${e.placar.alerta || 0} alertas</td>
        <td class="pequeno">${dataBR(e.criado_em)}</td></tr>`).join("")}</tbody></table>`
    : `<p class="pequeno">Nenhuma execução registrada ainda.</p>`}`;
  el.querySelectorAll("[data-testar]").forEach((b) => {
    b.onclick = () => { estado.alvoSelecionado = Number(b.dataset.testar); estado.vista = "executar"; desenhar(); };
  });
  const primeiro = document.getElementById("primeiro-alvo");
  if (primeiro) primeiro.onclick = () => { estado.vista = "alvos"; desenhar(); };
}

/* ================= alvos ================= */
function vistaAlvos(el) {
  const r = estado.resumo;
  const hoje = new Date(); const daqui90 = new Date(Date.now() + 90 * 864e5);
  const fmt = (d) => d.toISOString().slice(0, 10);
  el.innerHTML = `
    <h1 class="titulo-pagina">Alvos e autorização</h1>
    <p class="subtitulo">Nenhum alvo entra sem declaração de autorização, responsável,
      validade e confirmação digitada. A <span class="marcador">sonda ativa</span> só é liberada
      após a prova de controle: o token publicado em
      <span class="mono">/.well-known/qa-tester.txt</span> no próprio sistema.
      Sem token verificado, apenas a suíte passiva é executada.</p>
    ${avisos()}
    <div class="ficha mb24">
      <h3>Novo alvo autorizado</h3>
      <form id="form-alvo">
        <div class="linha-campos">
          <div class="campo"><label>Nome do alvo</label>
            <input id="alvo-nome" placeholder="Ex.: Meu portfólio" required></div>
          <div class="campo"><label>Endereço (URL)</label>
            <input id="alvo-url" placeholder="https://meusite.com.br ou http://127.0.0.1:8000" required>
            <div class="dica" id="dica-confirmacao">A confirmação digitada usa o host desse endereço.</div></div>
        </div>
        <div class="linha-campos">
          <div class="campo"><label>Tipo de autorização</label>
            <select id="alvo-tipo">
              <option value="proprio">Sistema próprio (é meu)</option>
              <option value="autorizado">Autorizado pelo dono (tenho permissão)</option>
              <option value="laboratorio">Laboratório local (localhost)</option>
            </select></div>
          <div class="campo"><label>Responsável pela autorização</label>
            <input id="alvo-responsavel" placeholder="Quem autorizou, nome e sobrenome" required></div>
        </div>
        <div class="linha-campos">
          <div class="campo"><label>Autorização válida até</label>
            <input id="alvo-expira" type="date" min="${fmt(hoje)}" value="${fmt(daqui90)}" required>
            <div class="dica">Autorização vencida bloqueia a execução. Validade máxima de 1 ano.</div></div>
          <div class="campo"><label>Escopo combinado</label>
            <input id="alvo-escopo" placeholder="Ex.: só o site público, horário comercial"></div>
        </div>
        <div class="campo"><label>Confirmação da trava</label>
          <input id="alvo-confirmacao" class="mono" placeholder="AUTORIZO TESTAR exemplo.com.br" required>
          <div class="dica">Digita exatamente <span class="mono" id="confirmacao-esperada">AUTORIZO TESTAR &lt;host&gt;</span>.
          É a assinatura digital dessa autorização.</div></div>
        <button class="botao primario" type="submit">Cadastrar alvo</button>
      </form>
    </div>

    <h2>Alvos cadastrados</h2>
    ${r.alvos.length ? r.alvos.map((a) => `
      <div class="ficha mb16">
        <h3>${esc(a.nome)} ${a.verificado ? carimbo("aprovado") : `<span class="carimbo bloqueado">só passiva</span>`}</h3>
        <p class="mono pequeno quebra">${esc(a.url)}</p>
        <p class="pequeno">${esc(ROTULO_TIPO[a.tipo_autorizacao] || a.tipo_autorizacao)} ·
          responsável: <strong>${esc(a.responsavel)}</strong> ·
          autorização até <strong>${soDataBR(a.autorizacao_expira)}</strong>
          ${a.escopo ? `· escopo: ${esc(a.escopo)}` : ""}</p>
        ${a.verificado
          ? `<p class="pequeno">Verificado em ${dataBR(a.verificado_em) || "laboratório local"}.
             Sonda ativa liberada dentro do escopo.</p>`
          : `<div class="evidencia">${esc(a.instrucao_verificacao)}</div>`}
        <div class="acoes">
          ${a.verificado ? "" : `<button class="botao mini" data-verificar="${a.id}">Verificar token</button>`}
          <button class="botao claro mini" data-testar="${a.id}">Executar testes</button>
          <button class="botao vermelho mini" data-apagar="${a.id}">Apagar alvo</button>
        </div>
      </div>`).join("")
    : `<div class="vazio">Nenhum alvo cadastrado.</div>`}`;

  const urlInput = document.getElementById("alvo-url");
  urlInput.oninput = () => {
    let host = "<host>";
    try {
      const bruto = urlInput.value.trim();
      host = new URL(/^https?:\/\//i.test(bruto) ? bruto : "https://" + bruto).hostname || host;
    } catch (e) { /* host ainda incompleto */ }
    document.getElementById("confirmacao-esperada").textContent = `AUTORIZO TESTAR ${host}`;
    document.getElementById("alvo-confirmacao").placeholder = `AUTORIZO TESTAR ${host}`;
  };

  document.getElementById("form-alvo").onsubmit = async (ev) => {
    ev.preventDefault(); limparAvisos();
    try {
      const dados = await api("/api/alvos", { method: "POST", body: {
        nome: document.getElementById("alvo-nome").value,
        url: urlInput.value,
        tipo_autorizacao: document.getElementById("alvo-tipo").value,
        responsavel: document.getElementById("alvo-responsavel").value,
        autorizacao_expira: document.getElementById("alvo-expira").value,
        escopo: document.getElementById("alvo-escopo").value,
        confirmacao: document.getElementById("alvo-confirmacao").value,
      }});
      estado.alvoSelecionado = dados.alvo.id;
      estado.mensagem = dados.alvo.verificado
        ? "Alvo cadastrado e verificado como laboratório local. Pronto para executar."
        : "Alvo cadastrado. Publique o token no sistema e clique em Verificar para liberar a sonda ativa.";
      await carregarTudo(); desenhar();
    } catch (e) { estado.erro = e.message; desenhar(); }
  };
  el.querySelectorAll("[data-verificar]").forEach((b) => {
    b.onclick = async () => {
      limparAvisos(); b.disabled = true; b.textContent = "Conferindo token…";
      try {
        const dados = await api(`/api/alvos/${b.dataset.verificar}/verificar`, { method: "POST", body: {} });
        estado.mensagem = dados.mensagem;
      } catch (e) { estado.erro = e.message; }
      await carregarTudo(); desenhar();
    };
  });
  el.querySelectorAll("[data-testar]").forEach((b) => {
    b.onclick = () => { estado.alvoSelecionado = Number(b.dataset.testar); estado.vista = "executar"; desenhar(); };
  });
  el.querySelectorAll("[data-apagar]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("Apagar esse alvo com execuções, defeitos e casos manuais dele?")) return;
      limparAvisos();
      try {
        await api(`/api/alvos/${b.dataset.apagar}`, { method: "DELETE" });
        estado.mensagem = "Alvo removido.";
        if (estado.alvoSelecionado === Number(b.dataset.apagar)) estado.alvoSelecionado = null;
      } catch (e) { estado.erro = e.message; }
      await carregarTudo(); desenhar();
    };
  });
}

/* ================= executar ================= */
function vistaExecutar(el) {
  const r = estado.resumo;
  if (!r.alvos.length) {
    el.innerHTML = `<h1 class="titulo-pagina">Executar testes</h1>${avisos()}
      <div class="vazio"><h3>Execução bloqueada pela trava</h3>
      <p>Cadastre um alvo autorizado para liberar a execução.</p>
      <button class="botao primario" id="ir-alvos">Cadastrar alvo</button></div>`;
    document.getElementById("ir-alvos").onclick = () => { estado.vista = "alvos"; desenhar(); };
    return;
  }
  const alvo = r.alvos.find((a) => a.id === estado.alvoSelecionado) || r.alvos[0];
  estado.alvoSelecionado = alvo.id;
  const ex = estado.execucaoAtual;
  el.innerHTML = `
    <h1 class="titulo-pagina">Executar testes</h1>
    <p class="subtitulo">Execução controlada: requisições sequenciais com pausa, teto por
      execução e User-Agent identificado. Somente GET, HEAD e OPTIONS —
      <span class="marcador">sem força bruta, sem exploração e sem impacto na disponibilidade</span>.
      Alvo sem token verificado executa apenas checagens passivas.</p>
    ${avisos()}
    <div class="ficha mb20">
      <div class="linha-campos">
        <div class="campo"><label>Alvo autorizado</label>
          <select id="exec-alvo">${r.alvos.map((a) => `
            <option value="${a.id}" ${a.id === alvo.id ? "selected" : ""}>
              ${esc(a.nome)} — ${esc(a.host)}${a.verificado ? "" : " (só passiva)"}</option>`).join("")}
          </select>
          <div class="dica">Autorização até ${soDataBR(alvo.autorizacao_expira)} ·
            ${alvo.verificado ? "verificada" : "aguardando token"}</div></div>
        <div class="campo"><label>Suíte</label>
          <select id="exec-suite">${estado.catalogo.suites.map((s) => `
            <option value="${s.id}" ${s.id === "completa" ? "selected" : ""}>
              ${esc(s.nome)} — ${s.total} checagens</option>`).join("")}</select>
          <div class="dica" id="dica-suite"></div></div>
      </div>
      <button class="botao primario" id="rodar">Executar suíte</button>
      <span class="pequeno" id="rodando"></span>
    </div>
    <div id="resultado-execucao">${ex ? htmlExecucao(ex, estado.comparacao) : ""}</div>`;

  const suiteSelect = document.getElementById("exec-suite");
  const mostrarDica = () => {
    const s = estado.catalogo.suites.find((x) => x.id === suiteSelect.value);
    document.getElementById("dica-suite").textContent = s ? s.descricao : "";
  };
  suiteSelect.onchange = mostrarDica; mostrarDica();
  document.getElementById("exec-alvo").onchange = (ev) => {
    estado.alvoSelecionado = Number(ev.target.value); estado.execucaoAtual = null; desenhar();
  };
  document.getElementById("rodar").onclick = async () => {
    limparAvisos();
    const botao = document.getElementById("rodar");
    botao.disabled = true;
    document.getElementById("rodando").textContent =
      " Executando de forma sequencial e controlada…";
    try {
      const dados = await api(`/api/alvos/${estado.alvoSelecionado}/executar`,
        { method: "POST", body: { suite: suiteSelect.value } });
      estado.execucaoAtual = dados.execucao;
      estado.comparacao = dados.comparacao;
      estado.filtroStatus = "todos";
      await carregarTudo();
    } catch (e) { estado.erro = e.message; }
    desenhar();
  };
  ligarBotoesExecucao(el);
}

function htmlExecucao(ex, comparacao) {
  const p = ex.placar;
  const filtros = ["todos", "reprovado", "alerta", "aprovado", "bloqueado", "nao_aplicavel", "info"];
  const resultados = ex.resultados.filter(
    (r) => estado.filtroStatus === "todos" || r.status === estado.filtroStatus);
  return `
  <div class="ficha mb18">
    <div class="flex-centro">
      <div class="nota-circulo" data-nota="${ex.nota}"><div class="nota-miolo"><b>${ex.nota}</b><span>nota · ${esc(ex.conceito)}</span></div></div>
      <div>
        <h3 class="m0">Execução #${ex.id} · suíte ${esc(ex.suite)}</h3>
        <p class="pequeno m4">${dataBR(ex.criado_em)} · ${ex.requisicoes} requisições ·
          ${ex.resultados.length} checagens</p>
        <div class="placar">
          <div class="item"><b class="verde-texto">${p.aprovado || 0}</b><span class="pequeno">aprovados</span></div>
          <div class="item"><b class="vermelho-texto">${p.reprovado || 0}</b><span class="pequeno">reprovados</span></div>
          <div class="item"><b class="amarelo-texto">${p.alerta || 0}</b><span class="pequeno">alertas</span></div>
          <div class="item"><b class="roxo-texto">${p.bloqueado || 0}</b><span class="pequeno">bloqueados</span></div>
        </div>
        ${ex.nota >= 75 ? carimbo("aprovado") : ex.nota >= 50 ? carimbo("alerta") : carimbo("reprovado")}
      </div>
    </div>
    ${comparacao ? `<div class="evidencia">Comparado com a execução anterior:
      nota ${comparacao.nota_antes} → ${comparacao.nota_agora} ·
      corrigidos: ${comparacao.corrigidos.length ? esc(comparacao.corrigidos.join("; ")) : "nenhum"} ·
      regressões: ${comparacao.regressoes.length ? esc(comparacao.regressoes.join("; ")) : "nenhuma"}</div>` : ""}
    <div class="acoes">
      <a class="botao claro mini" href="/api/execucoes/${ex.id}/relatorio.html" target="_blank" rel="noopener">Relatório HTML</a>
      <a class="botao claro mini" href="/api/execucoes/${ex.id}/relatorio.json">Baixar JSON</a>
      <a class="botao claro mini" href="/api/execucoes/${ex.id}/relatorio.csv">Baixar CSV</a>
    </div>
  </div>
  <div class="filtros">${filtros.map((f) => `
    <button class="filtro ${estado.filtroStatus === f ? "ativo" : ""}" data-filtro="${f}">
      ${f === "todos" ? "Todos" : ROTULO[f]}${f === "todos" ? ` (${ex.resultados.length})`
        : ` (${ex.resultados.filter((r) => r.status === f).length})`}</button>`).join("")}
  </div>
  ${resultados.length ? resultados.map((r) => `
    <div class="ficha ficha-compacta resultado ${esc(r.status)}">
      <div class="flex-topo">
        <div><strong>${esc(r.nome)}</strong><br>
          <span class="pequeno">${esc(r.familia)} · ${esc(r.owasp)} · ${esc(r.cwe)} · nível ${esc(r.nivel)}</span></div>
        <div>${etiquetaSeveridade(r.severidade)} ${carimbo(r.status)}</div>
      </div>
      <div class="evidencia">${esc(r.evidencia)}</div>
      <p class="pequeno m6"><strong>Por que importa:</strong> ${esc(r.descricao)}<br>
        <strong>Como corrigir:</strong> ${esc(r.correcao)}</p>
      ${["reprovado", "alerta"].includes(r.status) ? `
        <button class="botao claro mini" data-defeito="${esc(r.id)}">Abrir defeito dessa checagem</button>` : ""}
    </div>`).join("")
  : `<div class="vazio">Nenhum resultado neste filtro.</div>`}`;
}

function ligarBotoesExecucao(el) {
  el.querySelectorAll("[data-filtro]").forEach((b) => {
    b.onclick = () => { estado.filtroStatus = b.dataset.filtro; desenhar(); };
  });
  el.querySelectorAll("[data-defeito]").forEach((b) => {
    b.onclick = async () => {
      limparAvisos(); b.disabled = true;
      try {
        const dados = await api("/api/defeitos/de-execucao", { method: "POST", body: {
          execucao_id: estado.execucaoAtual.id, checagem_id: b.dataset.defeito } });
        estado.mensagem = `Defeito #${dados.defeito.id} aberto: ${dados.defeito.titulo}`;
        await carregarTudo();
      } catch (e) { estado.erro = e.message; }
      desenhar();
    };
  });
}

/* ================= biblioteca ================= */
function vistaBiblioteca(el) {
  const familias = ["todas", ...new Set(estado.catalogo.checagens.map((c) => c.familia))];
  const busca = estado.buscaBiblioteca.toLowerCase();
  const checagens = estado.catalogo.checagens.filter((c) =>
    (estado.familiaBiblioteca === "todas" || c.familia === estado.familiaBiblioteca) &&
    (!busca || (c.nome + c.familia + c.owasp + c.cwe).toLowerCase().includes(busca)));
  el.innerHTML = `
    <h1 class="titulo-pagina">Biblioteca de testes</h1>
    <p class="subtitulo">Catálogo completo: <strong>${estado.catalogo.checagens.length}
      checagens automáticas</strong> de triagem segura e <strong>${estado.catalogo.casos_manuais.length}
      casos manuais</strong> para o que a automação não comprova sozinha. Cada item com
      severidade, referência OWASP/CWE e orientação de correção.</p>
    ${avisos()}
    <div class="linha-campos">
      <div class="campo"><label>Buscar</label>
        <input id="busca" placeholder="Ex.: cookie, CSP, CWE-79, injeção" value="${esc(estado.buscaBiblioteca)}"></div>
      <div class="campo"><label>Família</label>
        <select id="familia">${familias.map((f) => `
          <option ${f === estado.familiaBiblioteca ? "selected" : ""}>${esc(f)}</option>`).join("")}</select></div>
    </div>
    <h2>Checagens automáticas (${checagens.length})</h2>
    <table class="tabela"><thead><tr><th>Checagem</th><th>Família</th><th>Severidade</th>
      <th>Nível</th><th>Referência</th></tr></thead><tbody>
      ${checagens.map((c) => `<tr><td><strong>${esc(c.nome)}</strong>
          <div class="pequeno">${esc(c.descricao)}</div>
          <div class="pequeno"><strong>Correção:</strong> ${esc(c.correcao)}</div></td>
        <td>${esc(c.familia)}</td><td>${etiquetaSeveridade(c.severidade)}</td>
        <td>${c.nivel === "ativo" ? '<span class="etiqueta pendente">ativo · exige token</span>'
                                  : '<span class="etiqueta">passivo</span>'}</td>
        <td class="pequeno">${esc(c.owasp)}<br>${esc(c.cwe)}</td></tr>`).join("")}
    </tbody></table>
    <h2 class="mt30">Casos manuais guiados (${estado.catalogo.casos_manuais.length})</h2>
    <table class="tabela"><thead><tr><th>Caso</th><th>Área</th><th>Severidade</th><th>Passos e esperado</th></tr></thead>
    <tbody>${estado.catalogo.casos_manuais.map((c) => `<tr>
      <td><strong>${esc(c.nome)}</strong><div class="pequeno">${esc(c.owasp)}</div></td>
      <td>${esc(c.area)}</td><td>${etiquetaSeveridade(c.severidade)}</td>
      <td class="pequeno"><strong>Passos:</strong> ${esc(c.passos)}<br>
        <strong>Esperado:</strong> ${esc(c.esperado)}</td></tr>`).join("")}
    </tbody></table>`;
  document.getElementById("busca").oninput = (ev) => {
    estado.buscaBiblioteca = ev.target.value;
    const pos = ev.target.selectionStart;
    desenhar();
    const campo = document.getElementById("busca");
    campo.focus(); campo.setSelectionRange(pos, pos);
  };
  document.getElementById("familia").onchange = (ev) => {
    estado.familiaBiblioteca = ev.target.value; desenhar();
  };
}

/* ================= casos manuais ================= */
async function vistaManuais(el) {
  const r = estado.resumo;
  if (!r.alvos.length) {
    el.innerHTML = `<h1 class="titulo-pagina">Casos manuais</h1>
      <div class="vazio"><h3>Cadastra um alvo autorizado primeiro</h3>
      <p>Casos manuais também exigem alvo próprio ou autorizado.</p></div>`;
    return;
  }
  const alvo = r.alvos.find((a) => a.id === estado.alvoSelecionado) || r.alvos[0];
  estado.alvoSelecionado = alvo.id;
  try {
    const dados = await api(`/api/alvos/${alvo.id}/casos-manuais`);
    estado.registrosManuais = dados.registros;
  } catch (e) { estado.erro = e.message; }
  const registros = estado.registrosManuais;
  const feitos = Object.keys(registros).length;
  const aprovados = Object.values(registros).filter((x) => x.resultado === "aprovado").length;
  el.innerHTML = `
    <h1 class="titulo-pagina">Casos manuais guiados</h1>
    <p class="subtitulo">Verificações que a automação não comprova: IDOR, escalação de
      privilégio, invalidação de sessão no logout, upload perigoso. Execute manualmente
      no alvo autorizado e registre o resultado com a evidência.</p>
    ${avisos()}
    <div class="campo largura480"><label>Alvo</label>
      <select id="manual-alvo">${r.alvos.map((a) => `
        <option value="${a.id}" ${a.id === alvo.id ? "selected" : ""}>${esc(a.nome)} — ${esc(a.host)}</option>`).join("")}
      </select></div>
    <div class="barra ${classeBarra(feitos ? (aprovados / Math.max(feitos, 1)) * 100 : 0)}">
      <div data-largura="${Math.round((feitos / estado.catalogo.casos_manuais.length) * 100)}"></div></div>
    <p class="pequeno">${feitos} de ${estado.catalogo.casos_manuais.length} casos registrados ·
      ${aprovados} aprovados</p>
    ${estado.catalogo.casos_manuais.map((c) => {
      const reg = registros[c.id];
      return `<div class="ficha ficha-compacta">
        <div class="flex-topo">
          <div><strong>${esc(c.nome)}</strong><br>
            <span class="pequeno">${esc(c.area)} · ${esc(c.owasp)}</span></div>
          <div>${etiquetaSeveridade(c.severidade)} ${reg ? carimbo(reg.resultado) : ""}</div>
        </div>
        <p class="pequeno"><strong>Passos:</strong> ${esc(c.passos)}<br>
          <strong>Esperado:</strong> ${esc(c.esperado)}</p>
        ${reg && reg.observacao ? `<div class="evidencia">${esc(reg.observacao)}</div>` : ""}
        <div class="acoes">
          <input id="obs-${esc(c.id)}" placeholder="Observação / evidência (opcional)"
            class="campo-obs"
            value="${esc(reg ? reg.observacao : "")}">
          <button class="botao mini" data-manual="${esc(c.id)}" data-resultado="aprovado">Aprovado</button>
          <button class="botao vermelho mini" data-manual="${esc(c.id)}" data-resultado="reprovado">Reprovado</button>
          <button class="botao claro mini" data-manual="${esc(c.id)}" data-resultado="nao_aplicavel">N/A</button>
        </div>
      </div>`;
    }).join("")}`;
  document.querySelectorAll("[data-largura]").forEach((x) => { x.style.width = x.dataset.largura + "%"; });
  document.getElementById("manual-alvo").onchange = (ev) => {
    estado.alvoSelecionado = Number(ev.target.value); desenhar();
  };
  el.querySelectorAll("[data-manual]").forEach((b) => {
    b.onclick = async () => {
      limparAvisos(); b.disabled = true;
      try {
        await api(`/api/alvos/${estado.alvoSelecionado}/casos-manuais`, { method: "POST", body: {
          caso_id: b.dataset.manual, resultado: b.dataset.resultado,
          observacao: document.getElementById(`obs-${b.dataset.manual}`).value } });
        estado.mensagem = "Caso manual registrado.";
        await carregarTudo();
      } catch (e) { estado.erro = e.message; }
      desenhar();
    };
  });
}

/* ================= defeitos ================= */
async function vistaDefeitos(el) {
  let defeitos = [];
  try { defeitos = (await api("/api/defeitos")).defeitos; }
  catch (e) { estado.erro = e.message; }
  const nomeAlvo = (id) => (estado.resumo.alvos.find((a) => a.id === id) || {}).nome || "—";
  el.innerHTML = `
    <h1 class="titulo-pagina">Defeitos</h1>
    <p class="subtitulo">Toda reprovação vira defeito rastreável, com passos de reprodução
      e correção sugerida. Ciclo de vida: <span class="marcador">aberto → em correção →
      reteste → fechado</span>, com regressão comparada à execução anterior.</p>
    ${avisos()}
    <details class="ficha mb20">
      <summary>Abrir defeito manualmente</summary>
      <form id="form-defeito" class="mt14">
        <div class="linha-campos">
          <div class="campo"><label>Título</label><input id="def-titulo" required></div>
          <div class="campo"><label>Severidade</label>
            <select id="def-severidade"><option value="critica">crítica</option><option value="alta">alta</option>
              <option value="media" selected>média</option><option value="baixa">baixa</option></select></div>
        </div>
        <div class="campo"><label>Descrição</label><textarea id="def-descricao" rows="3"></textarea></div>
        <div class="campo"><label>Passos de reprodução</label><textarea id="def-reproducao" rows="3"
          placeholder="1. ...&#10;2. ...&#10;3. Resultado observado"></textarea></div>
        <button class="botao primario" type="submit">Abrir defeito</button>
      </form>
    </details>
    ${defeitos.length ? defeitos.map((d) => `
      <div class="ficha ficha-compacta">
        <div class="flex-topo">
          <div><strong>#${d.id} · ${esc(d.titulo)}</strong><br>
            <span class="pequeno">alvo: ${esc(nomeAlvo(d.alvo_id))} · aberto em ${dataBR(d.criado_em)} ·
            atualizado em ${dataBR(d.atualizado_em)}</span></div>
          <div>${etiquetaSeveridade(d.severidade)}
            <span class="etiqueta">${esc(ROTULO_DEFEITO[d.status] || d.status)}</span></div>
        </div>
        ${d.descricao ? `<p class="pequeno pre-wrap">${esc(d.descricao)}</p>` : ""}
        ${d.reproducao ? `<div class="evidencia pre-wrap">${esc(d.reproducao)}</div>` : ""}
        <div class="acoes">
          <label class="pequeno"><strong>Status:</strong></label>
          <select data-status-defeito="${d.id}" class="select-status">
            ${Object.entries(ROTULO_DEFEITO).map(([valor, rotulo]) => `
              <option value="${valor}" ${valor === d.status ? "selected" : ""}>${rotulo}</option>`).join("")}
          </select>
        </div>
      </div>`).join("")
    : `<div class="vazio">Nenhum defeito registrado.</div>`}`;
  document.getElementById("form-defeito").onsubmit = async (ev) => {
    ev.preventDefault(); limparAvisos();
    try {
      await api("/api/defeitos", { method: "POST", body: {
        titulo: document.getElementById("def-titulo").value,
        severidade: document.getElementById("def-severidade").value,
        descricao: document.getElementById("def-descricao").value,
        reproducao: document.getElementById("def-reproducao").value,
        alvo_id: estado.alvoSelecionado } });
      estado.mensagem = "Defeito registrado.";
      await carregarTudo();
    } catch (e) { estado.erro = e.message; }
    desenhar();
  };
  el.querySelectorAll("[data-status-defeito]").forEach((s) => {
    s.onchange = async () => {
      limparAvisos();
      try {
        await api(`/api/defeitos/${s.dataset.statusDefeito}`,
                  { method: "PATCH", body: { status: s.value } });
        estado.mensagem = `Defeito #${s.dataset.statusDefeito} agora está: ${ROTULO_DEFEITO[s.value]}.`;
        await carregarTudo();
      } catch (e) { estado.erro = e.message; }
      desenhar();
    };
  });
}

/* ================= auditoria ================= */
async function vistaAuditoria(el) {
  let itens = [];
  try { itens = (await api("/api/auditoria")).auditoria; }
  catch (e) { estado.erro = e.message; }
  el.innerHTML = `
    <h1 class="titulo-pagina">Trilha de auditoria</h1>
    <p class="subtitulo">Registro completo de alvos, autorizações, verificações, execuções
      e defeitos. Em testes de segurança, <span class="marcador">comprovar a autorização</span>
      é tão importante quanto identificar a falha.</p>
    ${avisos()}
    ${itens.length ? `<table class="tabela"><thead><tr><th>Quando</th><th>Evento</th><th>Detalhe</th></tr></thead>
      <tbody>${itens.map((i) => `<tr><td class="pequeno">${dataBR(i.criado_em)}</td>
        <td><span class="etiqueta">${esc(i.evento)}</span></td>
        <td class="pequeno">${esc(i.detalhe)}</td></tr>`).join("")}</tbody></table>`
    : `<div class="vazio">Nenhum evento registrado.</div>`}`;
}

/* ================= partida ================= */
(async () => {
  try {
    const dados = await api("/api/eu");
    if (dados.usuario) {
      estado.usuario = dados.usuario;
      await carregarTudo();
      desenhar();
      return;
    }
  } catch (e) { /* sem sessão, cai no login */ }
  telaLogin();
})();
