import hashlib
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
from contextlib import contextmanager
from datetime import timedelta
from email.message import EmailMessage
from functools import wraps
from urllib.parse import urljoin

from flask import (Flask, abort, flash, g, get_flashed_messages, redirect,
                   render_template_string, request, session, url_for)
from werkzeug.exceptions import HTTPException, InternalServerError
from werkzeug.security import check_password_hash, generate_password_hash

# ============================================================
# CONFIGURACAO
# ============================================================
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "usuarios.db")
KEY_PATH = os.path.join(APP_DIR, "secret.key")

PRODUCAO = os.environ.get("APP_ENV", "development").lower() == "production"
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip()
COOKIE_SECURE = (os.environ.get("COOKIE_SECURE", "").lower() == "true"
                 or PUBLIC_BASE_URL.lower().startswith("https://"))
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()

app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_NAME="__Host-sid" if COOKIE_SECURE else "sid",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=64 * 1024,
)
if os.environ.get("TRUST_PROXY", "").lower() == "true":  # atras de nginx/Cloudflare
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


# ============================================================
# BANCO DE DADOS
# ============================================================
@contextmanager
def banco(escrita=False):
    """Abre o banco. Com escrita=True, tudo vira uma transacao unica."""
    db = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        if escrita:
            db.execute("BEGIN IMMEDIATE")
        yield db
        if escrita:
            db.execute("COMMIT")
    except BaseException:
        if escrita:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        raise
    finally:
        db.close()


def iniciar_banco():
    with banco(True) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL, email TEXT UNIQUE NOT NULL, senha TEXT NOT NULL,
            criado_em TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        # Migracao: ALTER TABLE nao aceita DEFAULT CURRENT_TIMESTAMP (bug da versao anterior).
        cols = {r[1] for r in db.execute("PRAGMA table_info(usuarios)")}
        novas = {
            "criado_em": "TEXT NOT NULL DEFAULT ''",
            "is_admin": "INTEGER NOT NULL DEFAULT 0",
            "ativo": "INTEGER NOT NULL DEFAULT 1",
            "sv": "INTEGER NOT NULL DEFAULT 0",   # versao da sessao (invalida logins antigos)
            "ultimo_login": "TEXT",
        }
        for nome, ddl in novas.items():
            if nome not in cols:
                db.execute(f"ALTER TABLE usuarios ADD COLUMN {nome} {ddl}")
        db.execute("UPDATE usuarios SET criado_em = CURRENT_TIMESTAMP WHERE criado_em = ''")
        db.execute("""CREATE TABLE IF NOT EXISTS redefinicoes (
            id INTEGER PRIMARY KEY AUTOINCREMENT, usuario_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE, expira_em INTEGER NOT NULL,
            usado INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE)""")
        db.execute("CREATE TABLE IF NOT EXISTS tentativas (chave TEXT NOT NULL, ts INTEGER NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS ix_tent ON tentativas(chave, ts)")
        db.execute("""CREATE TABLE IF NOT EXISTS auditoria (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            ator TEXT, acao TEXT NOT NULL, alvo TEXT, detalhe TEXT, ip TEXT)""")
        db.execute("DELETE FROM tentativas WHERE ts < ?", (int(time.time()) - 86400,))
        db.execute("DELETE FROM redefinicoes WHERE expira_em < ? OR usado = 1",
                   (int(time.time()) - 86400,))
        if ADMIN_EMAIL:
            db.execute("UPDATE usuarios SET is_admin = 1 WHERE email = ?", (ADMIN_EMAIL,))


def carregar_chave():
    """Chave de sessao: variavel SECRET_KEY ou arquivo secret.key (fora do banco)."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH) as arq:
            return arq.read().strip()
    chave = None
    with banco(True) as db:  # migra a chave que a versao antiga guardava no banco
        db.execute("CREATE TABLE IF NOT EXISTS configuracoes (chave TEXT PRIMARY KEY, valor TEXT NOT NULL)")
        r = db.execute("SELECT valor FROM configuracoes WHERE chave='secret_key'").fetchone()
        if r:
            chave = r["valor"]
            db.execute("DELETE FROM configuracoes WHERE chave='secret_key'")
    chave = chave or secrets.token_hex(32)
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, chave.encode())
    os.close(fd)
    return chave


iniciar_banco()
app.secret_key = carregar_chave()
try:
    os.chmod(DB_PATH, 0o600)
except OSError:
    pass
DUMMY_HASH = generate_password_hash("senha-falsa")  # iguala o tempo de login com e-mail inexistente


# ============================================================
# TEMPLATE (HTML + CSS + JS)
# ============================================================
TEMPLATE = r"""<!DOCTYPE html>
<html lang="pt-BR"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0f1115">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%233b82f6'/%3E%3Ctext x='16' y='23' font-size='20' text-anchor='middle' fill='white' font-family='Arial' font-weight='700'%3EL%3C/text%3E%3C/svg%3E">
<title>{{ titulo }} | Login System</title>
<style nonce="{{ nonce }}">
:root{color-scheme:dark;--bg:#0f1115;--panel:#171a21;--line:#272c37;--text:#e6e8ee;--muted:#9096a5;--accent:#3b82f6;--ok:#22c55e;--bad:#ef4444}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:20px;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
a{color:#7aa7f5;text-decoration:none}a:hover{text-decoration:underline}
.top{width:100%;max-width:1000px;display:flex;justify-content:space-between;align-items:center;gap:14px;padding-bottom:16px;margin-bottom:28px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;color:var(--text)}
.logo{width:32px;height:32px;border-radius:8px;background:var(--accent);display:grid;place-items:center;font-weight:700}
nav{display:flex;align-items:center;flex-wrap:wrap;gap:14px;font-size:14px}nav a{color:var(--muted)}nav a:hover{color:var(--text)}
main{width:100%;max-width:1000px;flex:1}
.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:24px}
.card{max-width:420px;margin:0 auto}
h1{margin:0 0 6px;font-size:24px}h2{margin:0 0 10px;font-size:17px}
.sub{color:var(--muted);margin:0 0 20px;font-size:14px}
.field{margin-bottom:15px}label{display:block;margin-bottom:6px;font-size:13px;color:#c5c9d4}
input[type=text],input[type=email],input[type=password],input[type=search]{width:100%;padding:11px 12px;border-radius:7px;border:1px solid var(--line);background:#0f1115;color:var(--text);font:inherit}
input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.pw{position:relative}.pw input{padding-right:78px}
.pw .toggle{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:auto;background:none;border:0;color:var(--muted);padding:6px;font-size:12px}
button,.btn{display:inline-block;width:100%;padding:11px 14px;border:0;border-radius:7px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer;text-align:center}
button:hover,.btn:hover{filter:brightness(1.1);text-decoration:none}
.ghost{background:#222732;border:1px solid var(--line);color:var(--text)}
.mini{width:auto;padding:4px 9px;font-size:12px;background:#222732;border:1px solid var(--line);color:var(--text)}
.mini.bad{color:#fca5a5;border-color:#5b2a2a}
.link{width:auto;background:none;padding:0;color:var(--muted);font-weight:400}
.msg{padding:10px 12px;border-radius:7px;margin-bottom:16px;font-size:14px;border:1px solid #5b2a2a;background:#2a1719;color:#fca5a5;overflow-wrap:anywhere}
.msg.success{border-color:#1f5c37;background:#14261c;color:#86efac}.msg.info{border-color:#2c4a7a;background:#15202f;color:#b4cdf7}
.foot{margin-top:18px;text-align:center;color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:14px;margin-top:14px}.g4{grid-template-columns:repeat(4,1fr)}
.big{font-size:22px;font-weight:700;overflow-wrap:anywhere}.panel p{color:var(--muted);margin:6px 0 0;font-size:14px}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}th{color:var(--muted);font-weight:600}
.tag{padding:2px 8px;border-radius:99px;font-size:11px;background:#222732;border:1px solid var(--line)}.tag.a{color:#93c5fd}.tag.b{color:#fca5a5}
form.inline{display:inline;margin:0}.bar{display:flex;gap:8px;margin:14px 0}.bar button{width:auto}
.note{width:100%;max-width:1000px;text-align:center;color:#666d7d;font-size:12px;padding-top:22px}
.err{text-align:center;padding:50px 0}.err .big{font-size:54px}
@media(max-width:700px){body{padding:14px}.grid,.g4{grid-template-columns:1fr 1fr}.card{padding:20px}}
@media(max-width:460px){.grid,.g4{grid-template-columns:1fr}}
</style></head><body>
{% macro csrf_in() %}<input type="hidden" name="csrf_token" value="{{ csrf }}">{% endmacro %}
{% macro campo(n, rot, tipo='text', val='', extra='', pfx='') %}<div class="field"><label for="{{ pfx }}{{ n }}">{{ rot }}</label><input id="{{ pfx }}{{ n }}" name="{{ n }}" type="{{ tipo }}" value="{{ val }}" {{ extra|safe }}></div>{% endmacro %}
{% macro senha(n, rot, auto, pfx='', ph='') %}<div class="field"><label for="{{ pfx }}{{ n }}">{{ rot }}</label><div class="pw"><input id="{{ pfx }}{{ n }}" name="{{ n }}" type="password" maxlength="128" autocomplete="{{ auto }}" placeholder="{{ ph }}" required><button class="toggle" type="button" data-toggle="{{ pfx }}{{ n }}">Mostrar</button></div></div>{% endmacro %}
{% macro acao(x, a, rot, conf='', cls='') %}<form class="inline" method="post" action="{{ url_for('admin_acao', uid=x['id']) }}"{% if conf %} data-confirm="{{ conf }}"{% endif %}>{{ csrf_in() }}<input type="hidden" name="acao" value="{{ a }}"><input type="hidden" name="q" value="{{ q|default('') }}"><button class="mini {{ cls }}">{{ rot }}</button></form>{% endmacro %}
<header class="top">
<a class="brand" href="{{ url_for('painel') if u else url_for('login') }}"><span class="logo">L</span>Login System</a>
<nav>{% if u %}
<a href="{{ url_for('painel') }}">Painel</a><a href="{{ url_for('perfil') }}">Meu perfil</a>
{% if u['is_admin'] %}<a href="{{ url_for('admin') }}">Admin</a>{% endif %}
<form class="inline" method="post" action="{{ url_for('sair') }}">{{ csrf_in() }}<button class="link">Sair</button></form>
{% else %}<a href="{{ url_for('login') }}">Entrar</a><a href="{{ url_for('cadastro') }}">Criar conta</a>{% endif %}</nav>
</header>
<main>
{% macro avisos() %}{% for cat, m in msgs %}<div class="msg {{ cat }}">{{ m }}</div>{% endfor %}{% endmacro %}

{% if pagina == 'login' %}<section class="card"><h1>Entrar</h1><p class="sub">Acesse sua conta para continuar.</p>{{ avisos() }}
<form method="post">{{ csrf_in() }}{{ campo('email','E-mail','email',f.get('email',''),'maxlength="254" autocomplete="email" required')}}
{{ senha('senha','Senha','current-password') }}
<p class="foot"><a href="{{ url_for('recuperar') }}">Esqueceu a senha?</a></p><button>Entrar</button></form>
<p class="foot">Não tem conta? <a href="{{ url_for('cadastro') }}">Criar conta</a></p></section>

{% elif pagina == 'cadastro' %}<section class="card"><h1>Criar conta</h1><p class="sub">Preencha os dados para começar.</p>{{ avisos() }}
<form method="post">{{ csrf_in() }}{{ campo('nome','Nome','text',f.get('nome',''),'maxlength="60" autocomplete="name" required') }}
{{ campo('email','E-mail','email',f.get('email',''),'maxlength="254" autocomplete="email" required') }}
{{ senha('senha','Senha','new-password',ph='Mínimo de 8 caracteres') }}{{ senha('confirmar','Confirmar senha','new-password') }}
<button>Criar conta</button></form><p class="foot">Já tem conta? <a href="{{ url_for('login') }}">Entrar</a></p></section>

{% elif pagina == 'recuperar' %}<section class="card"><h1>Recuperar senha</h1><p class="sub">Informe o e-mail da conta para receber um link de redefinição.</p>{{ avisos() }}
<form method="post">{{ csrf_in() }}{{ campo('email','E-mail','email','','maxlength="254" autocomplete="email" required') }}<button>Enviar link</button></form>
<p class="foot"><a href="{{ url_for('login') }}">Voltar ao login</a></p></section>

{% elif pagina == 'redefinir' %}<section class="card"><h1>Nova senha</h1><p class="sub">Escolha uma senha nova.</p>{{ avisos() }}
<form method="post">{{ csrf_in() }}{{ senha('senha','Nova senha','new-password') }}{{ senha('confirmar','Confirmar senha','new-password') }}<button>Salvar senha</button></form></section>

{% elif pagina == 'painel' %}{{ avisos() }}<section class="panel"><h1>Olá, {{ u['nome'] }}</h1><p>Você está conectado.{% if u['is_admin'] %} Sua conta tem acesso de administrador.{% endif %}</p></section>
<div class="grid"><article class="panel"><h2>E-mail</h2><div class="big">{{ u['email'] }}</div></article>
<article class="panel"><h2>Membro desde</h2><div class="big">{{ u['criado_em'][:10] }}</div></article>
<article class="panel"><h2>Perfil</h2><p>Atualize seu nome e e-mail.</p><p><a href="{{ url_for('perfil') }}">Editar perfil →</a></p></article>
<article class="panel"><h2>Segurança</h2><p>Troque sua senha quando precisar.</p><p><a href="{{ url_for('perfil') }}#senha">Alterar senha →</a></p></article></div>

{% elif pagina == 'perfil' %}{{ avisos() }}<div class="grid">
<article class="panel"><h2>Dados da conta</h2>{% if m_perfil %}<div class="msg {{ m_perfil[0] }}">{{ m_perfil[1] }}</div>{% endif %}
<form method="post" action="{{ url_for('perfil') }}">{{ csrf_in() }}{{ campo('nome','Nome','text',f.get('nome',u['nome']),'maxlength="60" required','p_') }}
{{ campo('email','E-mail','email',f.get('email',u['email']),'maxlength="254" required','p_') }}{{ senha('senha_atual','Senha atual (para confirmar)','current-password','p_') }}<button>Salvar</button></form></article>
<article class="panel" id="senha"><h2>Alterar senha</h2>{% if m_senha %}<div class="msg {{ m_senha[0] }}">{{ m_senha[1] }}</div>{% endif %}
<form method="post" action="{{ url_for('alterar_senha') }}">{{ csrf_in() }}{{ senha('senha_atual','Senha atual','current-password','s_') }}{{ senha('nova_senha','Nova senha','new-password','s_') }}{{ senha('confirmar','Confirmar nova senha','new-password','s_') }}<button>Atualizar senha</button></form></article></div>

{% elif pagina == 'admin' %}{{ avisos() }}<h1>Administração</h1><p class="sub">Visão geral do sistema.</p>
<div class="grid g4"><div class="panel"><h2>Usuários</h2><div class="big">{{ s['total'] }}</div></div><div class="panel"><h2>Admins</h2><div class="big">{{ s['admins'] or 0 }}</div></div>
<div class="panel"><h2>Bloqueados</h2><div class="big">{{ s['bloq'] or 0 }}</div></div><div class="panel"><h2>Novos (7 dias)</h2><div class="big">{{ s['novos'] or 0 }}</div></div></div>
<div class="bar"><a class="btn" href="{{ url_for('admin_usuarios') }}">Gerenciar usuários</a></div>
<section class="panel"><h2>Atividade recente (UTC)</h2><div class="scroll"><table><tr><th>Quando</th><th>Quem</th><th>Ação</th><th>Alvo</th><th>IP</th></tr>
{% for l in logs %}<tr><td>{{ l['ts'] }}</td><td>{{ l['ator'] }}</td><td>{{ l['acao'] }}</td><td>{{ l['alvo'] }}</td><td>{{ l['ip'] }}</td></tr>{% endfor %}</table></div></section>

{% elif pagina == 'usuarios' %}{{ avisos() }}<h1>Usuários</h1>
<form class="bar" method="get"><input type="search" name="q" value="{{ q }}" placeholder="Buscar por nome ou e-mail"><button>Buscar</button></form>
<section class="panel"><div class="scroll"><table><tr><th>Usuário</th><th>Perfil</th><th>Status</th><th>Último login</th><th>Ações</th></tr>
{% for x in lista %}<tr><td>{{ x['nome'] }}<br><span class="sub">{{ x['email'] }}</span></td>
<td><span class="tag {{ 'a' if x['is_admin'] }}">{{ 'Admin' if x['is_admin'] else 'Usuário' }}</span></td>
<td><span class="tag {{ '' if x['ativo'] else 'b' }}">{{ 'Ativo' if x['ativo'] else 'Bloqueado' }}</span></td>
<td>{{ x['ultimo_login'] or '—' }}</td>
<td>{% if x['id'] == u['id'] %}<span class="sub">(você)</span>{% else %}
{{ acao(x, 'desbloquear' if not x['ativo'] else 'bloquear', 'Desbloquear' if not x['ativo'] else 'Bloquear', '' if not x['ativo'] else 'Bloquear este usuário?') }}
{{ acao(x, 'rebaixar' if x['is_admin'] else 'promover', 'Remover admin' if x['is_admin'] else 'Tornar admin', 'Alterar permissão de admin?') }}
{{ acao(x, 'encerrar', 'Encerrar sessões') }}{{ acao(x, 'link', 'Link de senha') }}
{{ acao(x, 'excluir', 'Excluir', 'Excluir a conta e todos os dados? Não dá para desfazer.', 'bad') }}{% endif %}</td></tr>{% endfor %}</table></div></section>

{% elif pagina == 'erro' %}<section class="err"><div class="big">{{ codigo }}</div><h1>{{ titulo }}</h1><p class="sub">{{ texto }}</p><p><a href="{{ url_for('login') }}">Voltar ao início</a></p></section>
{% endif %}
</main>
<footer class="note">Login System</footer>
<script nonce="{{ nonce }}">
document.querySelectorAll('[data-toggle]').forEach(function(b){b.addEventListener('click',function(){var c=document.getElementById(b.dataset.toggle);var m=c.type==='password';c.type=m?'text':'password';b.textContent=m?'Ocultar':'Mostrar'})});
document.querySelectorAll('form[data-confirm]').forEach(function(f){f.addEventListener('submit',function(e){if(!confirm(f.dataset.confirm))e.preventDefault()})});
</script></body></html>
"""


# ============================================================
# AUXILIARES
# ============================================================
def nonce():
    if "nonce" not in g:
        g.nonce = secrets.token_urlsafe(16)
    return g.nonce


def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def ip():
    return request.remote_addr or "?"


def email_valido(email):
    return len(email) <= 254 and bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email))


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


COMUNS = {"12345678", "123456789", "1234567890", "11111111", "12341234", "password",
          "password1", "senha123", "senha1234", "qwertyui", "abc12345", "admin123", "iloveyou"}


def erro_senha(s, email=""):
    if not 8 <= len(s) <= 128:
        return "A senha precisa ter entre 8 e 128 caracteres."
    if s.lower() in COMUNS or s.lower() == email or len(set(s)) < 3:
        return "Escolha uma senha menos previsível."
    return None


def bloqueado(chave, maximo, janela):
    with banco() as db:
        n = db.execute("SELECT COUNT(*) c FROM tentativas WHERE chave = ? AND ts > ?",
                       (chave, int(time.time()) - janela)).fetchone()["c"]
    return n >= maximo


def registrar(chave):
    with banco(True) as db:
        db.execute("INSERT INTO tentativas (chave, ts) VALUES (?, ?)", (chave, int(time.time())))


def log(acao, alvo="", detalhe="", ator=None):
    """Registra na auditoria. Nao chame dentro de outro banco(True) aberto."""
    ator = ator or usuario_atual()
    with banco(True) as db:
        db.execute("INSERT INTO auditoria (ator, acao, alvo, detalhe, ip) VALUES (?,?,?,?,?)",
                   (ator["email"] if ator else "-", acao, alvo, detalhe, ip()))


def usuario_atual():
    if "u" not in g:
        g.u = None
        if session.get("uid"):
            with banco() as db:
                u = db.execute("SELECT * FROM usuarios WHERE id = ?", (session["uid"],)).fetchone()
            if u and u["ativo"] and u["sv"] == session.get("sv"):
                g.u = u
            else:
                session.clear()
    return g.u


def login_necessario(f):
    @wraps(f)
    def w(*a, **k):
        if not usuario_atual():
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def admin_necessario(f):
    @wraps(f)
    @login_necessario
    def w(*a, **k):
        if not usuario_atual()["is_admin"]:
            abort(403)
        return f(*a, **k)
    return w


def renderizar(pagina, titulo, status=200, msgs=(), **ctx):
    todas = [("error", m) for m in msgs] + get_flashed_messages(with_categories=True)
    html = render_template_string(TEMPLATE, pagina=pagina, titulo=titulo, msgs=todas,
                                  u=usuario_atual(), csrf=csrf(), nonce=nonce(),
                                  f=request.form, **ctx)
    return html, status


def confere_senha(u, digitada):
    """Confere a senha atual com limite de tentativas (protege contra sessao roubada)."""
    chave = f"s:{u['id']}"
    if bloqueado(chave, 5, 900):
        return False
    if check_password_hash(u["senha"], digitada):
        return True
    registrar(chave)
    return False


def criar_token(db, uid):
    token = secrets.token_urlsafe(32)
    db.execute("UPDATE redefinicoes SET usado = 1 WHERE usuario_id = ? AND usado = 0", (uid,))
    db.execute("INSERT INTO redefinicoes (usuario_id, token_hash, expira_em) VALUES (?,?,?)",
               (uid, hash_token(token), int(time.time()) + 20 * 60))
    return token


def montar_link(base, token):
    return urljoin(base.rstrip("/") + "/", "redefinir/" + token)


def enviar_email(destino, link):
    host, user = os.environ.get("SMTP_HOST"), os.environ.get("SMTP_USER")
    pwd, porta = os.environ.get("SMTP_PASSWORD"), int(os.environ.get("SMTP_PORT", "587"))
    remetente = os.environ.get("SMTP_FROM") or user
    if not all([host, user, pwd, remetente]):
        if not PRODUCAO:
            print(f"\n[RECUPERACAO LOCAL] Link temporario:\n{link}\n")
        return
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "Redefinição de senha", remetente, destino
    msg.set_content(f"Abra este link em até 20 minutos para redefinir sua senha:\n{link}\n\n"
                    "Se você não pediu isso, ignore esta mensagem.")
    with smtplib.SMTP(host, porta, timeout=20) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(user, pwd)
        s.send_message(msg)


def enviar_em_segundo_plano(destino, link):
    def tarefa():
        try:
            enviar_email(destino, link)
        except Exception:
            app.logger.exception("Falha ao enviar e-mail de recuperacao")
    threading.Thread(target=tarefa, daemon=True).start()  # evita vazar existencia da conta pelo tempo


# ============================================================
# SEGURANCA GLOBAL
# ============================================================
@app.before_request
def antes():
    nonce()
    if request.method == "POST":  # CSRF em todo POST
        recebido, salvo = request.form.get("csrf_token", ""), session.get("csrf", "")
        if not (recebido and salvo and secrets.compare_digest(recebido, salvo)):
            abort(400)


@app.after_request
def cabecalhos(resp):
    n = nonce()
    resp.headers["Content-Security-Policy"] = (
        f"default-src 'none'; style-src 'nonce-{n}'; script-src 'nonce-{n}'; img-src data:; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cache-Control"] = "no-store"
    if COOKIE_SECURE:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


TEXTOS = {400: "Formulário expirado ou inválido. Volte e tente de novo.",
          403: "Você não tem permissão para acessar esta página.",
          404: "A página que você procura não existe.",
          413: "O envio é grande demais.", 429: "Muitas tentativas. Aguarde um pouco."}


@app.errorhandler(Exception)
def erro(e):
    if not isinstance(e, HTTPException):
        app.logger.exception("Erro interno")
        e = InternalServerError()
    return renderizar("erro", e.name, e.code, codigo=e.code,
                      texto=TEXTOS.get(e.code, "Algo deu errado. Tente novamente."))


# ============================================================
# ROTAS: LOGIN, CADASTRO, RECUPERACAO
# ============================================================
@app.route("/", methods=["GET", "POST"])
def login():
    if usuario_atual():
        return redirect(url_for("painel"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        digitada = request.form.get("senha", "")
        k_par, k_ip = f"l:{ip()}:{email}", f"li:{ip()}"
        if bloqueado(k_par, 5, 900) or bloqueado(k_ip, 30, 900):
            return renderizar("login", "Entrar", 429, ["Muitas tentativas. Aguarde alguns minutos."])
        with banco() as db:
            u = db.execute("SELECT * FROM usuarios WHERE email = ?", (email,)).fetchone()
        certa = check_password_hash(u["senha"] if u else DUMMY_HASH, digitada)
        if u and certa:
            if not u["ativo"]:
                log("login_bloqueado", email)
                return renderizar("login", "Entrar", 403, ["Conta desativada. Fale com um administrador."])
            with banco(True) as db:
                db.execute("DELETE FROM tentativas WHERE chave = ?", (k_par,))
                db.execute("UPDATE usuarios SET ultimo_login = CURRENT_TIMESTAMP WHERE id = ?", (u["id"],))
            session.clear()
            session.permanent = True
            session["uid"], session["sv"] = u["id"], u["sv"]
            g.pop("u", None)
            log("login", ator=u)
            return redirect(url_for("painel"))
        registrar(k_par)
        registrar(k_ip)
        log("login_falhou", email)
        return renderizar("login", "Entrar", 401, ["E-mail ou senha incorretos."])
    return renderizar("login", "Entrar")


@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if usuario_atual():
        return redirect(url_for("painel"))
    if request.method == "POST":
        nome = " ".join(request.form.get("nome", "").split())
        email = request.form.get("email", "").strip().lower()
        s, c = request.form.get("senha", ""), request.form.get("confirmar", "")
        if bloqueado(f"c:{ip()}", 10, 3600):
            return renderizar("cadastro", "Criar conta", 429, ["Muitos cadastros deste endereço. Tente mais tarde."])
        registrar(f"c:{ip()}")
        if not 2 <= len(nome) <= 60:
            erro_msg = "O nome precisa ter entre 2 e 60 caracteres."
        elif not email_valido(email):
            erro_msg = "Digite um e-mail válido."
        elif erro_senha(s, email):
            erro_msg = erro_senha(s, email)
        elif s != c:
            erro_msg = "As senhas não coincidem."
        else:
            erro_msg = None
        if erro_msg:
            return renderizar("cadastro", "Criar conta", 400, [erro_msg])
        try:
            with banco(True) as db:
                ja_tem_admin = db.execute("SELECT 1 FROM usuarios WHERE is_admin = 1").fetchone()
                # Em desenvolvimento, a primeira conta vira admin. Em producao use ADMIN_EMAIL.
                eh_admin = int(not PRODUCAO and not ja_tem_admin)
                db.execute("INSERT INTO usuarios (nome, email, senha, is_admin) VALUES (?,?,?,?)",
                           (nome, email, generate_password_hash(s), eh_admin))
        except sqlite3.IntegrityError:
            return renderizar("cadastro", "Criar conta", 400, ["Este e-mail já está cadastrado."])
        log("cadastro", email, "admin" if eh_admin else "")
        flash("Conta criada! Entre com seus dados." + (" Você é o administrador." if eh_admin else ""), "success")
        return redirect(url_for("login"))
    return renderizar("cadastro", "Criar conta")


@app.route("/recuperar", methods=["GET", "POST"])
def recuperar():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        resposta = ["Se o e-mail estiver cadastrado, enviaremos as instruções."]
        k = f"r:{ip()}"
        if email_valido(email) and not bloqueado(k, 5, 3600):
            registrar(k)
            # Em producao exige PUBLIC_BASE_URL: o cabecalho Host pode ser forjado (envenena o link).
            base = PUBLIC_BASE_URL or (None if PRODUCAO else request.host_url)
            with banco(True) as db:
                u = db.execute("SELECT id FROM usuarios WHERE email = ?", (email,)).fetchone()
                token = criar_token(db, u["id"]) if u and base else None
            if token:
                enviar_em_segundo_plano(email, montar_link(base, token))
            elif u:
                app.logger.error("Defina PUBLIC_BASE_URL para enviar links de recuperacao.")
        flash(resposta[0], "success")
        return renderizar("recuperar", "Recuperar senha")
    return renderizar("recuperar", "Recuperar senha")


@app.route("/redefinir/<token>", methods=["GET", "POST"])
def redefinir(token):
    if len(token) > 200:
        abort(404)
    digest = hash_token(token)
    consulta = ("SELECT usuario_id FROM redefinicoes WHERE token_hash = ? AND usado = 0 AND expira_em > ?")
    with banco() as db:
        reg = db.execute(consulta, (digest, int(time.time()))).fetchone()
    if reg is None:
        return renderizar("login", "Entrar", 400, ["Link inválido ou expirado. Solicite outro."])
    if request.method == "POST":
        s, c = request.form.get("senha", ""), request.form.get("confirmar", "")
        if erro_senha(s):
            return renderizar("redefinir", "Nova senha", 400, [erro_senha(s)])
        if s != c:
            return renderizar("redefinir", "Nova senha", 400, ["As senhas não coincidem."])
        with banco(True) as db:
            atual = db.execute(consulta, (digest, int(time.time()))).fetchone()
            if atual:
                db.execute("UPDATE usuarios SET senha = ?, sv = sv + 1 WHERE id = ?",
                           (generate_password_hash(s), atual["usuario_id"]))
                db.execute("UPDATE redefinicoes SET usado = 1 WHERE usuario_id = ?", (atual["usuario_id"],))
        if not atual:
            return renderizar("login", "Entrar", 400, ["Este link já foi usado ou expirou."])
        flash("Senha redefinida. Faça login.", "success")
        return redirect(url_for("login"))
    return renderizar("redefinir", "Nova senha")


@app.post("/sair")
def sair():
    session.clear()
    flash("Você saiu da sua conta.", "success")
    return redirect(url_for("login"))


# ============================================================
# ROTAS: PAINEL E PERFIL
# ============================================================
@app.route("/painel")
@login_necessario
def painel():
    return renderizar("painel", "Painel")


@app.route("/perfil", methods=["GET", "POST"])
@login_necessario
def perfil():
    u, m = usuario_atual(), None
    if request.method == "POST":
        nome = " ".join(request.form.get("nome", "").split())
        email = request.form.get("email", "").strip().lower()
        if not 2 <= len(nome) <= 60:
            m = ("error", "O nome precisa ter entre 2 e 60 caracteres.")
        elif not email_valido(email):
            m = ("error", "Digite um e-mail válido.")
        elif not confere_senha(u, request.form.get("senha_atual", "")):
            m = ("error", "Senha atual incorreta (ou muitas tentativas).")
        else:
            try:
                with banco(True) as db:
                    db.execute("UPDATE usuarios SET nome = ?, email = ? WHERE id = ?", (nome, email, u["id"]))
                    if email != u["email"]:
                        db.execute("UPDATE redefinicoes SET usado = 1 WHERE usuario_id = ?", (u["id"],))
                g.pop("u", None)
                log("perfil_atualizado")
                flash("Dados atualizados.", "success")
                return redirect(url_for("perfil"))
            except sqlite3.IntegrityError:
                m = ("error", "Este e-mail já pertence a outra conta.")
    return renderizar("perfil", "Meu perfil", 400 if m else 200, m_perfil=m)


@app.post("/alterar-senha")
@login_necessario
def alterar_senha():
    u = usuario_atual()
    nova, c = request.form.get("nova_senha", ""), request.form.get("confirmar", "")
    if not confere_senha(u, request.form.get("senha_atual", "")):
        m = "Senha atual incorreta (ou muitas tentativas)."
    elif erro_senha(nova, u["email"]):
        m = erro_senha(nova, u["email"])
    elif nova != c:
        m = "A confirmação não corresponde à nova senha."
    elif check_password_hash(u["senha"], nova):
        m = "Escolha uma senha diferente da atual."
    else:
        with banco(True) as db:
            db.execute("UPDATE usuarios SET senha = ?, sv = sv + 1 WHERE id = ?",
                       (generate_password_hash(nova), u["id"]))
            db.execute("UPDATE redefinicoes SET usado = 1 WHERE usuario_id = ?", (u["id"],))
        log("senha_alterada", ator=u)
        session.clear()
        flash("Senha alterada. Entre novamente.", "success")
        return redirect(url_for("login"))
    return renderizar("perfil", "Meu perfil", 400, m_senha=("error", m))


# ============================================================
# ROTAS: ADMIN
# ============================================================
@app.route("/admin")
@admin_necessario
def admin():
    with banco() as db:
        s = db.execute("""SELECT COUNT(*) total, SUM(is_admin) admins, SUM(1 - ativo) bloq,
                          SUM(criado_em >= datetime('now', '-7 day')) novos FROM usuarios""").fetchone()
        logs = db.execute("SELECT * FROM auditoria ORDER BY id DESC LIMIT 25").fetchall()
    return renderizar("admin", "Administração", s=s, logs=logs)


@app.route("/admin/usuarios")
@admin_necessario
def admin_usuarios():
    q = request.args.get("q", "").strip()[:80]
    like = "%" + q.replace("%", "").replace("_", "") + "%"
    with banco() as db:
        lista = db.execute("SELECT * FROM usuarios WHERE nome LIKE ? OR email LIKE ? ORDER BY id DESC LIMIT 200",
                           (like, like)).fetchall()
    return renderizar("usuarios", "Usuários", lista=lista, q=q)


@app.post("/admin/usuarios/<int:uid>")
@admin_necessario
def admin_acao(uid):
    adm, acao = usuario_atual(), request.form.get("acao", "")
    if acao not in {"bloquear", "desbloquear", "promover", "rebaixar", "encerrar", "link", "excluir"}:
        abort(400)
    if uid == adm["id"]:
        flash("Você não pode alterar a própria conta por aqui.", "error")
        return redirect(url_for("admin_usuarios"))
    aviso = None
    with banco(True) as db:
        alvo = db.execute("SELECT * FROM usuarios WHERE id = ?", (uid,)).fetchone()
        if not alvo:
            abort(404)
        if acao == "bloquear":
            db.execute("UPDATE usuarios SET ativo = 0, sv = sv + 1 WHERE id = ?", (uid,))
        elif acao == "desbloquear":
            db.execute("UPDATE usuarios SET ativo = 1 WHERE id = ?", (uid,))
        elif acao == "promover":
            db.execute("UPDATE usuarios SET is_admin = 1 WHERE id = ?", (uid,))
        elif acao == "rebaixar":
            db.execute("UPDATE usuarios SET is_admin = 0 WHERE id = ?", (uid,))
        elif acao == "encerrar":
            db.execute("UPDATE usuarios SET sv = sv + 1 WHERE id = ?", (uid,))
        elif acao == "link":
            aviso = "Link de redefinição (vale 20 min, envie só ao dono): " + montar_link(
                PUBLIC_BASE_URL or request.host_url, criar_token(db, uid))
        elif acao == "excluir":
            db.execute("DELETE FROM usuarios WHERE id = ?", (uid,))
    log("admin_" + acao, alvo["email"])
    flash(aviso or "Ação concluída.", "info" if aviso else "success")
    return redirect(url_for("admin_usuarios", q=request.form.get("q", "")))


# ============================================================
# INICIAR
# ============================================================
if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "criar-admin":  # python app.py criar-admin voce@email.com
        with banco(True) as db:
            n = db.execute("UPDATE usuarios SET is_admin = 1 WHERE email = ?", (sys.argv[2].lower(),)).rowcount
        print("Admin definido." if n else "Usuário não encontrado: cadastre a conta primeiro.")
        sys.exit(0)
    with banco() as db:
        sem_admin = not db.execute("SELECT 1 FROM usuarios WHERE is_admin = 1").fetchone()
    print("=" * 52)
    print("Login System em http://127.0.0.1:5000")
    if sem_admin:
        print("Nenhum admin ainda. Em desenvolvimento, a PRIMEIRA conta criada vira admin.")
        print("Conta já existe? Rode: python app.py criar-admin seu@email.com")
    print("=" * 52)
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=False)
