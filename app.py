"""Сақтандыру компаниясының веб-сайты (тек Python стандартты кітапханасы + SQLite).

Қосымша пакет орнату қажет емес.
Іске қосу:  python app.py   →   http://127.0.0.1:5000
"""
import csv
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from datetime import date, datetime
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from database import BASE_DIR, get_db, hash_password, init_db, verify_password

# Сайт арқылы енгізілген барлық жаңа деректер осы БІР файлға жазылады
LOG_FILE = BASE_DIR / "жаңа_деректер.csv"
ACTIONS = {"add": "Қосылды", "edit": "Өзгертілді", "delete": "Жойылды"}
SESSIONS = {}  # sid -> {"csrf": ..., "user": {...} | None, "flash": [...], "seen": уақыт}
SESSION_TTL = 8 * 3600      # белсенсіз сессия 8 сағаттан кейін өшеді
MAX_SESSIONS = 2000         # жад толып кетпеуі үшін
FAILED_LOGINS = {}          # ip -> [сәтсіз әрекет уақыттары]
LOGIN_LIMIT, LOGIN_WINDOW = 8, 300
LOG_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()

STATUS_POLICY = ["Белсенді", "Аяқталды", "Тоқтатылды"]
STATUS_CLAIM = ["Қаралуда", "Бекітілді", "Қабылданбады"]
METHODS = ["Карта", "Қолма-қол", "Банк аударымы"]
CATEGORIES = ["Міндетті", "Ерікті"]

# ---------------------------------------------------------------- кестелер
# Өріс түрлері: text, number, date, email, textarea, select (options), fk (sql)
# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
TABLES = {
    "clients": {
        "title": "Клиенттер", "single": "клиент",
        "list_sql": "SELECT * FROM clients ORDER BY full_name COLLATE KAZAKH",
        "cols": [("id", "№"), ("full_name", "Аты-жөні"), ("iin", "ЖСН"), ("birth_date", "Туған күні"),
                 ("phone", "Телефон"), ("email", "Email"), ("city", "Қала")],
        "fields": [("full_name", "Аты-жөні", "text", True), ("iin", "ЖСН (12 сан)", "text", True),
                   ("birth_date", "Туған күні", "date", True), ("phone", "Телефон", "text", False),
                   ("email", "Email", "email", False), ("city", "Қала", "text", False)],
    },
    "agents": {
        "title": "Агенттер", "single": "агент",
        "list_sql": "SELECT * FROM agents ORDER BY full_name COLLATE KAZAKH",
        "cols": [("id", "№"), ("full_name", "Аты-жөні"), ("phone", "Телефон"),
                 ("hire_date", "Қабылданған күні"), ("commission_rate", "Комиссия, %")],
        "fields": [("full_name", "Аты-жөні", "text", True), ("phone", "Телефон", "text", False),
                   ("hire_date", "Жұмысқа қабылданған күні", "date", True),
                   ("commission_rate", "Комиссия, % (0–30)", "decimal", True)],
    },
    "insurance_types": {
        "title": "Сақтандыру түрлері", "single": "сақтандыру түрі",
        "list_sql": "SELECT * FROM insurance_types ORDER BY name COLLATE KAZAKH",
        "cols": [("id", "№"), ("name", "Атауы"), ("category", "Санаты"), ("base_tariff", "Базалық тариф, %")],
        "fields": [("name", "Атауы", "text", True), ("category", "Санаты", ("select", CATEGORIES), True),
                   ("base_tariff", "Базалық тариф, %", "decimal", True)],
    },
    "policies": {
        "title": "Полистер", "single": "полис",
        "list_sql": """SELECT p.id, p.policy_number, c.full_name AS client, a.full_name AS agent, t.name AS type,
                       p.insured_sum, p.premium, p.start_date, p.end_date, p.status
                       FROM policies p JOIN clients c ON c.id = p.client_id
                       JOIN agents a ON a.id = p.agent_id JOIN insurance_types t ON t.id = p.type_id
                       ORDER BY p.id DESC""",
        "cols": [("id", "№"), ("policy_number", "Полис нөмірі"), ("client", "Клиент"), ("agent", "Агент"),
                 ("type", "Түрі"), ("insured_sum", "Сома, ₸"), ("premium", "Сыйлықақы, ₸"),
                 ("start_date", "Басталуы"), ("end_date", "Аяқталуы"), ("status", "Мәртебесі")],
        "fields": [("policy_number", "Полис нөмірі", "text", True),
                   ("client_id", "Клиент", ("fk", "SELECT id, full_name AS label FROM clients ORDER BY full_name COLLATE KAZAKH"), True),
                   ("agent_id", "Агент", ("fk", "SELECT id, full_name AS label FROM agents ORDER BY full_name COLLATE KAZAKH"), True),
                   ("type_id", "Сақтандыру түрі", ("fk", "SELECT id, name AS label FROM insurance_types ORDER BY name COLLATE KAZAKH"), True),
                   ("insured_sum", "Сақтандыру сомасы, ₸", "number", True), ("premium", "Сыйлықақы, ₸", "number", True),
                   ("start_date", "Басталу күні", "date", True), ("end_date", "Аяқталу күні", "date", True),
                   ("status", "Мәртебесі", ("select", STATUS_POLICY), True)],
    },
    "payments": {
        "title": "Төлемдер", "single": "төлем",
        "list_sql": """SELECT m.id, p.policy_number, c.full_name AS client, m.payment_date, m.amount, m.method
                       FROM payments m JOIN policies p ON p.id = m.policy_id JOIN clients c ON c.id = p.client_id
                       ORDER BY m.payment_date DESC, m.id DESC""",
        "cols": [("id", "№"), ("policy_number", "Полис"), ("client", "Клиент"), ("payment_date", "Төлем күні"),
                 ("amount", "Сомасы, ₸"), ("method", "Тәсілі")],
        "fields": [("policy_id", "Полис", ("fk", """SELECT p.id, p.policy_number || ' — ' || c.full_name AS label
                                                    FROM policies p JOIN clients c ON c.id = p.client_id ORDER BY p.id DESC"""), True),
                   ("payment_date", "Төлем күні", "date", True), ("amount", "Сомасы, ₸", "number", True),
                   ("method", "Төлем тәсілі", ("select", METHODS), True)],
    },
    "claims": {
        "title": "Сақтандыру жағдайлары", "single": "сақтандыру жағдайы",
        "list_sql": """SELECT k.id, p.policy_number, c.full_name AS client, k.claim_date, k.description,
                       k.claimed_amount, k.approved_amount, k.status
                       FROM claims k JOIN policies p ON p.id = k.policy_id JOIN clients c ON c.id = p.client_id
                       ORDER BY k.claim_date DESC, k.id DESC""",
        "cols": [("id", "№"), ("policy_number", "Полис"), ("client", "Клиент"), ("claim_date", "Күні"),
                 ("description", "Сипаттамасы"), ("claimed_amount", "Талап, ₸"),
                 ("approved_amount", "Бекітілген, ₸"), ("status", "Мәртебесі")],
        "fields": [("policy_id", "Полис", ("fk", """SELECT p.id, p.policy_number || ' — ' || c.full_name AS label
                                                    FROM policies p JOIN clients c ON c.id = p.client_id ORDER BY p.id DESC"""), True),
                   ("claim_date", "Өтініш күні", "date", True), ("description", "Оқиға сипаттамасы", "textarea", True),
                   ("claimed_amount", "Талап етілген сома, ₸", "number", True),
                   ("approved_amount", "Бекітілген сома, ₸ (шешім болмаса бос қалдырыңыз)", "number", False),
                   ("status", "Мәртебесі", ("select", STATUS_CLAIM), True)],
    },
}




# ---------------------------------------------------------------- көмекші функциялар
def esc(value):
    return html.escape("" if value is None else str(value))


def money(value):
    return "—" if value is None else f"{int(value):,}".replace(",", " ")


MONEY_COLS = ("insured_sum", "premium", "amount", "claimed_amount", "approved_amount")


def log_event(action, table, record_id, login, data):
    """Жаңа деректерді БІР CSV файлға тіркеу (Excel ашатындай UTF-8 BOM-мен)."""
    with LOG_LOCK:
        new_file = not LOG_FILE.exists()
        with open(LOG_FILE, "a", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=";")
            if new_file:
                writer.writerow(["Уақыты", "Пайдаланушы", "Әрекет", "Кесте", "Жазба №", "Деректер (JSON)"])
            writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), login, ACTIONS[action],
                             table, record_id, json.dumps(data, ensure_ascii=False)])


def friendly_error(e):
    msg = str(e)
    if "UNIQUE" in msg:
        return "Мұндай мән базада бар (ЖСН, полис нөмірі немесе атау қайталануға тиіс емес)."
    if "FOREIGN KEY" in msg:
        return "Бұл жазба басқа жазбалармен байланысты, сондықтан жойылмайды (немесе сілтеме қате)."
    if "CHECK" in msg or "constraint" in msg.lower():
        return ("Деректер ережеге сәйкес емес: ЖСН 12 саннан тұруы, күндер ЖЖЖЖ-АА-КК пішімінде болуы, "
                "сомалар оң болуы, аяқталу күні басталудан кейін болуы, бекітілген сома талап етілгеннен аспауы керек.")
    if "NOT NULL" in msg:
        return "Міндетті өріс бос қалды."
    return "Қате: " + msg


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def validate_business_rules(conn, table, values, rid):
    """Деректер базасының CHECK шектеулерінен тыс бизнес-ережелер."""
    today = date.today().isoformat()
    if table == "clients":
        if values["birth_date"] > today:
            raise ValueError("Туған күні болашақта бола алмайды.")
        if values.get("email") and not EMAIL_RE.match(values["email"]):
            raise ValueError("Email мекенжайы дұрыс емес.")
    elif table == "agents" and values["hire_date"] > today:
        raise ValueError("Жұмысқа қабылданған күн болашақта бола алмайды.")
    elif table == "policies" and rid:
        paid = conn.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE policy_id = ?", (rid,)).fetchone()[0]
        if values["premium"] < paid:
            raise ValueError(f"Сыйлықақы осы полис бойынша төленген соманың ({money(paid)} ₸) астында бола алмайды.")
    elif table in ("payments", "claims"):
        pol = conn.execute("SELECT * FROM policies WHERE id = ?", (values["policy_id"],)).fetchone()
        if pol is None:
            raise ValueError("Таңдалған полис табылмады.")
        if table == "payments":
            if values["payment_date"] < pol["start_date"]:
                raise ValueError("Төлем күні полистің басталу күнінен ерте бола алмайды.")
            paid = conn.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE policy_id = ? AND id != ?",
                                (pol["id"], rid or 0)).fetchone()[0]
            if paid + values["amount"] > pol["premium"]:
                left = pol["premium"] - paid
                raise ValueError(f"Төлем сыйлықақыдан асып кетеді. Бұл полис бойынша қалған сома: {money(left)} ₸.")
        else:
            if not pol["start_date"] <= values["claim_date"] <= pol["end_date"]:
                raise ValueError("Сақтандыру жағдайы полистің қолдану мерзімінен тыс болып тұр "
                                 f"({pol['start_date']} — {pol['end_date']}).")
            status, approved = values["status"], values["approved_amount"]
            if status == "Қаралуда" and approved is not None:
                raise ValueError("«Қаралуда» мәртебесінде бекітілген сома болмауы керек.")
            if status == "Бекітілді" and not approved:
                raise ValueError("«Бекітілді» мәртебесінде бекітілген соманы көрсетіңіз.")
            if approved is not None and approved > values["claimed_amount"]:
                raise ValueError("Бекітілген сома талап етілген соммадан артық болмауы керек (ереже).")
            if status == "Қабылданбады":
                if approved:
                    raise ValueError("«Қабылданбады» мәртебесінде бекітілген сома нөл болуы керек.")
                values["approved_amount"] = 0


def parse_values(cfg, form):
    values = {}
    for name, label, kind, required in cfg["fields"]:
        raw = (form.get(name) or "").strip()
        if raw == "":
            if required:
                raise ValueError(f"«{label}» өрісі міндетті.")
            values[name] = None
            continue
        kind_name = kind if isinstance(kind, str) else kind[0]
        if kind_name == "number":
            if not raw.lstrip("-").isdigit() or len(raw) > 15:
                raise ValueError(f"«{label}» өрісіне бүтін сан енгізіңіз (15 таңбадан аспайтын).")
            values[name] = int(raw)
        elif kind_name == "decimal":
            try:
                values[name] = float(raw.replace(",", "."))
            except ValueError:
                raise ValueError(f"«{label}» өрісіне сан енгізіңіз.")
            if not -1e9 < values[name] < 1e9:  # inf / nan / өте үлкен мәндер
                raise ValueError(f"«{label}» өрісіндегі сан рұқсат етілген аралықтан тыс.")
        elif kind_name == "fk":
            if not raw.isdigit() or len(raw) > 9:
                raise ValueError(f"«{label}» өрісін таңдаңыз.")
            values[name] = int(raw)
        else:
            values[name] = raw
    return values


# ---------------------------------------------------------------- HTML жасау
def layout(ctx, title, content):
    user = ctx.session["user"]
    nav = ""
    if user:
        links = [("/", "Басты бет")] + [(f"/t/{k}", t["title"]) for k, t in TABLES.items()] + [("/reports", "Есептер")]
        if user["role"] == "admin":
            links.append(("/users", "Пайдаланушылар"))
        nav = "<nav>" + "".join(
            f'<a href="{u}"{" class=on" if ctx.path == u else ""}>{esc(t)}</a>' for u, t in links) + "</nav>"
        role = " (әкімші)" if user["role"] == "admin" else ""
        nav += (f'<div class="who"><span>{esc(user["login"])}{role}</span><a href="/password">Құпия сөз</a>'
                f'<form method="post" action="/logout" style="margin:0">{csrf_field(ctx)}'
                f'<button class="btn sm sec" type="submit">Шығу</button></form></div>')
    flashes = "".join(f'<div class="flash {c}">{esc(m)}</div>' for c, m in ctx.session.pop("flash", []))
    return f"""<!doctype html><html lang="kk"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)}</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
<header><a class="brand" href="/">🛡 Сақтандыру компаниясы</a>{nav}</header>
<main>{flashes}{content}</main>
<script>document.addEventListener("submit", function (e) {{
  if (e.target.classList.contains("del") && !confirm("Жазбаны жою керек пе?")) e.preventDefault();
}});</script></body></html>"""


def csrf_field(ctx):
    return f'<input type="hidden" name="csrf" value="{esc(ctx.session["csrf"])}">'


def flash(ctx, category, message):
    ctx.session.setdefault("flash", []).append((category, message))


def render_list(ctx, table, cfg, rows, q):
    is_admin = ctx.session["user"]["role"] == "admin"
    head = "".join(f'<th{" class=num" if k in MONEY_COLS else ""}>{esc(label)}</th>' for k, label in cfg["cols"])
    body = ""
    for r in rows:
        cells = ""
        for key, _label in cfg["cols"]:
            v = r[key]
            if key == "status":
                cells += f'<td><span class="badge b-{esc(v)}">{esc(v)}</span></td>'
            elif key in MONEY_COLS:
                cells += f'<td class="num">{money(v)}</td>'
            else:
                cells += f'<td>{esc(v) if v is not None else "—"}</td>'
        delete = ""
        if is_admin:
            delete = (f'<form method="post" class="del" action="/t/{table}/{r["id"]}/delete">{csrf_field(ctx)}'
                      f'<button class="btn red">Жою</button></form>')
        body += (f'<tr>{cells}<td class="act"><a class="btn sec sm" href="/t/{table}/{r["id"]}/edit">Өзгерту</a> '
                 f'{delete}</td></tr>')
    if not rows:
        body = f'<tr><td colspan="{len(cfg["cols"]) + 1}" class="empty">Жазба табылмады</td></tr>'
    clear = f'<a class="btn sec" href="/t/{table}">Тазалау</a>' if q else ""
    return f"""<h1>{esc(cfg["title"])}</h1>
<div class="toolbar"><form method="get"><input name="q" value="{esc(q)}" placeholder="Іздеу...">
<button class="btn sec">Іздеу</button>{clear}</form>
<a class="btn" href="/t/{table}/new">+ Қосу</a></div>
<div class="tablewrap"><table><tr>{head}<th></th></tr>{body}</table></div>
<p class="muted">Барлығы: {len(rows)}</p>"""


def render_form(ctx, table, cfg, values, editing):
    conn = get_db()
    fields = ""
    for name, label, kind, required in cfg["fields"]:
        kind_name = kind if isinstance(kind, str) else kind[0]
        v = values.get(name)
        v = "" if v is None else v
        req = " required" if required else ""
        star = ' <span class="req">*</span>' if required else ""
        if kind_name in ("select", "fk"):
            if kind_name == "select":
                options = [(x, x) for x in kind[1]]
            else:
                options = [(r["id"], r["label"]) for r in conn.execute(kind[1])]
            opts = '<option value="">— таңдаңыз —</option>' + "".join(
                f'<option value="{esc(val)}"{" selected" if str(val) == str(v) else ""}>{esc(text)}</option>'
                for val, text in options)
            control = f'<select name="{name}"{req}>{opts}</select>'
        elif kind_name == "textarea":
            control = f'<textarea name="{name}" rows="3"{req}>{esc(v)}</textarea>'
        elif kind_name == "date":
            control = f'<input type="date" name="{name}" value="{esc(v)}"{req}>'
        elif kind_name == "number":
            control = f'<input type="number" step="1" name="{name}" value="{esc(v)}"{req}>'
        elif kind_name == "decimal":
            control = f'<input type="number" step="0.01" name="{name}" value="{esc(v)}"{req}>'
        elif kind_name == "email":
            control = f'<input type="email" name="{name}" value="{esc(v)}">'
        else:
            control = f'<input name="{name}" value="{esc(v)}"{req}>'
        fields += f"<label>{esc(label)}{star}</label>{control}"
    conn.close()
    action = "өзгерту" if editing else "жаңа жазба"
    return f"""<h1>{esc(cfg["title"])}: {action}</h1>
<div class="card form"><form method="post">{csrf_field(ctx)}{fields}
<p style="margin-top:20px"><button class="btn">Сақтау</button>
<a class="btn sec" href="/t/{table}">Болдырмау</a></p></form></div>"""


def simple_table(headers, rows, num_cols=(), empty="Жоқ"):
    head = "".join(f'<th{" class=num" if i in num_cols else ""}>{esc(h)}</th>' for i, h in enumerate(headers))
    body = "".join("<tr>" + "".join(
        f'<td{" class=num" if i in num_cols else ""}>{c}</td>' for i, c in enumerate(r)) + "</tr>" for r in rows)
    if not rows:
        body = f'<tr><td colspan="{len(headers)}" class="empty">{empty}</td></tr>'
    return f'<div class="tablewrap"><table><tr>{head}</tr>{body}</table></div>'


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def page_reports():
    c = get_db()
    by_status = c.execute("""SELECT status, COUNT(*) AS n, SUM(premium) AS prem
                             FROM policies GROUP BY status ORDER BY n DESC""").fetchall()
    loss = c.execute("""SELECT t.name,
            (SELECT COALESCE(SUM(m.amount),0) FROM payments m JOIN policies p ON p.id=m.policy_id WHERE p.type_id=t.id) AS paid,
            (SELECT COALESCE(SUM(k.approved_amount),0) FROM claims k JOIN policies p ON p.id=k.policy_id WHERE p.type_id=t.id) AS claims
            FROM insurance_types t ORDER BY t.name COLLATE KAZAKH""").fetchall()
    expiring = c.execute("""SELECT p.policy_number, cl.full_name, p.end_date,
                            CAST(julianday(p.end_date) - julianday(date('now','localtime')) AS INTEGER) AS days
                            FROM policies p JOIN clients cl ON cl.id=p.client_id
                            WHERE p.status='Белсенді' AND p.end_date BETWEEN date('now','localtime') AND date('now','localtime','+60 day')
                            ORDER BY p.end_date""").fetchall()
    unpaid = c.execute("""SELECT p.policy_number, cl.full_name,
                          COALESCE(SUM(m.amount), 0) AS paid,
                          p.premium - COALESCE(SUM(m.amount), 0) AS debt
                          FROM policies p
                          JOIN clients cl ON cl.id = p.client_id
                          LEFT JOIN payments m ON m.policy_id = p.id
                          GROUP BY p.id, p.policy_number, cl.full_name, p.premium
                          HAVING p.premium - COALESCE(SUM(m.amount), 0) > 0
                          ORDER BY debt DESC""").fetchall()
    agents = c.execute("""SELECT a.full_name,
                          COUNT(p.id) AS n,
                          SUM(p.premium) AS prem,
                          ROUND(SUM(p.premium * a.commission_rate / 100)) AS comm
                          FROM agents a
                          JOIN policies p ON p.agent_id = a.id
                          GROUP BY a.id, a.full_name
                          ORDER BY comm DESC""").fetchall()
    c.close()
    t1 = simple_table(["Мәртебесі", "Саны", "Сыйлықақы, ₸"],
                      [[f'<span class="badge b-{esc(r["status"])}">{esc(r["status"])}</span>', r["n"], money(r["prem"])]
                       for r in by_status], num_cols=(1, 2))
    t2 = simple_table(["Агент", "Полис", "Сыйлықақы, ₸", "Комиссия, ₸"],
                      [[esc(r["full_name"]), r["n"], money(r["prem"]), money(r["comm"])] for r in agents],
                      num_cols=(1, 2, 3))
    t3 = simple_table(["Түрі", "Түскен сыйлықақы, ₸", "Бекітілген төлемдер, ₸", "Шығындылық"],
                      [[esc(r["name"]), money(r["paid"]), money(r["claims"]),
                        f'{r["claims"] / r["paid"] * 100:.1f} %' if r["paid"] else "—"] for r in loss],
                      num_cols=(1, 2, 3))
    t4 = simple_table(["Полис", "Клиент", "Аяқталуы", "Қалды, күн"],
                      [[esc(r["policy_number"]), esc(r["full_name"]), esc(r["end_date"]), r["days"]] for r in expiring],
                      num_cols=(3,))
    t5 = simple_table(["Полис", "Клиент", "Төленді, ₸", "Қарыз, ₸"],
                      [[esc(r["policy_number"]), esc(r["full_name"]), money(r["paid"]), money(r["debt"])]
                       for r in unpaid], num_cols=(2, 3))
    return f"""<h1>Қорытынды есептер</h1>
<div class="two"><div><h2>Полистер мәртебесі бойынша (GROUP BY)</h2>{t1}</div>
<div><h2>Агенттер нәтижесі (JOIN)</h2>{t2}</div></div>
<h2>Сақтандыру түрлері бойынша шығындылық</h2>{t3}
<div class="two"><div><h2>Мерзімі 60 күн ішінде аяқталатын полистер</h2>{t4}</div>
<div><h2>Сыйлықақысы толық төленбеген полистер</h2>{t5}</div></div>"""


def auth_card(ctx, title, fields, button, other):
    return f"""<div class="card auth"><h1>{title}</h1><form method="post" class="form">{csrf_field(ctx)}{fields}
<p><button class="btn" style="width:100%">{button}</button></p></form>
<p class="muted" style="text-align:center">{other}</p></div>"""


# ---------------------------------------------------------------- сұранысты өңдеу
class Context:
    """Бір HTTP сұранысының деректері."""

    def __init__(self, handler, method):
        self.handler = handler
        self.method = method
        parsed = urlparse(handler.path)
        self.path = parsed.path
        self.query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        self.form = {}
        if method == "POST":
            try:
                length = max(0, int(handler.headers.get("Content-Length") or 0))
            except ValueError:
                length = 0
            raw = handler.rfile.read(min(length, 1_000_000)).decode("utf-8", "replace")
            self.form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        try:
            jar = cookies.SimpleCookie(handler.headers.get("Cookie", ""))
        except cookies.CookieError:
            jar = {}
        sid = jar["sid"].value if "sid" in jar else ""
        self.sid, self.session, self.new_cookie = sid, None, False
        with STATE_LOCK:
            self.session = SESSIONS.get(sid)
            if self.session is not None and time.time() - self.session["seen"] > SESSION_TTL:
                SESSIONS.pop(sid, None)
                self.session = None
            if self.session is None:
                self._start_session(None)
            else:
                self.session["seen"] = time.time()

    def _start_session(self, user):
        """Жаңа сессия жасау (STATE_LOCK ішінде шақырылады)."""
        if len(SESSIONS) >= MAX_SESSIONS:  # ең ескі анонимді сессияларды өшіру
            old = sorted((v["seen"], k) for k, v in SESSIONS.items() if v["user"] is None)
            for _, key in old[:MAX_SESSIONS // 4]:
                SESSIONS.pop(key, None)
        self.sid = secrets.token_hex(24)
        self.session = {"csrf": secrets.token_hex(16), "user": user, "flash": [], "seen": time.time()}
        SESSIONS[self.sid] = self.session
        self.new_cookie = True

    def login(self, user):
        """Кіргенде жаңа сессия идентификаторы беріледі."""
        with STATE_LOCK:
            SESSIONS.pop(self.sid, None)
            self._start_session(user)

    def logout(self):
        with STATE_LOCK:
            SESSIONS.pop(self.sid, None)
            self._start_session(None)

    def client_ip(self):
        return self.handler.client_address[0]


class Response:
    def __init__(self, body="", status=200, location=None, content_type="text/html; charset=utf-8"):
        self.body, self.status, self.location, self.content_type = body, status, location, content_type


def redirect(url):
    return Response(status=303, location=url)


def message_page(ctx, status, title, text):
    return Response(layout(ctx, title, f'<div class="card"><h1>{esc(title)}</h1><p>{esc(text)}</p>'
                                       f'<a class="btn" href="/">Басты бетке</a></div>'), status)


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def route(ctx):
    """Негізгі маршруттау: (әдіс, жол) → жауап."""
    path, method, user = ctx.path, ctx.method, ctx.session["user"]

    if method == "POST" and not secrets.compare_digest(ctx.form.get("csrf", ""), ctx.session["csrf"]):
        return message_page(ctx, 400, "Қате сұраныс", "Қауіпсіздік белгісі жарамсыз. Бетті жаңартып, қайталап көріңіз.")

    if path == "/login":
        if method == "POST":
            ip, now = ctx.client_ip(), time.time()
            with STATE_LOCK:
                attempts = [t for t in FAILED_LOGINS.get(ip, []) if now - t < LOGIN_WINDOW]
                FAILED_LOGINS[ip] = attempts
            if len(attempts) >= LOGIN_LIMIT:
                flash(ctx, "error", "Тым көп сәтсіз әрекет. Бірнеше минуттан кейін қайталап көріңіз.")
            else:
                conn = get_db()
                row = conn.execute("SELECT * FROM users WHERE login = ?",
                                   (ctx.form.get("login", "").strip(),)).fetchone()
                conn.close()
                password = ctx.form.get("password", "")
                if row and verify_password(password, row["password_hash"]):
                    with STATE_LOCK:
                        FAILED_LOGINS.pop(ip, None)
                    ctx.login({"id": row["id"], "login": row["login"], "role": row["role"]})
                    if row["role"] == "admin" and password == "admin123":
                        flash(ctx, "error", "Назар аударыңыз: әкімшінің әдепкі құпия сөзі әлі ауыстырылмаған. "
                                            "Жоғарыдағы «Құпия сөз» батырмасымен ауыстырыңыз.")
                    nxt = ctx.query.get("next", "")
                    safe = nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt
                    return redirect(nxt if safe else "/")
                with STATE_LOCK:
                    FAILED_LOGINS.setdefault(ip, []).append(now)
                flash(ctx, "error", "Логин немесе құпия сөз қате.")
        fields = ('<label>Логин</label><input name="login" autofocus required>'
                  '<label>Құпия сөз</label><input name="password" type="password" required>')
        return Response(layout(ctx, "Кіру", auth_card(
            ctx, "Жүйеге кіру", fields, "Кіру", 'Аккаунтыңыз жоқ па? <a href="/register">Тіркелу</a>')))

    if path == "/register":
        if method == "POST":
            login_, pw, pw2 = (ctx.form.get("login", "").strip(), ctx.form.get("password", ""),
                               ctx.form.get("password2", ""))
            if len(login_) < 3:
                flash(ctx, "error", "Логин кемінде 3 таңбадан тұруы керек.")
            elif len(pw) < 6:
                flash(ctx, "error", "Құпия сөз кемінде 6 таңбадан тұруы керек.")
            elif pw != pw2:
                flash(ctx, "error", "Құпия сөздер сәйкес келмейді.")
            else:
                conn = get_db()
                try:
                    cur = conn.execute("INSERT INTO users (login, password_hash, role) VALUES (?,?,'user')",
                                       (login_, hash_password(pw)))
                    conn.commit()
                    ctx.login({"id": cur.lastrowid, "login": login_, "role": "user"})
                    flash(ctx, "ok", "Тіркелу сәтті аяқталды. Қош келдіңіз!")
                    return redirect("/")
                except sqlite3.IntegrityError:
                    flash(ctx, "error", "Мұндай логин бұрыннан бар.")
                finally:
                    conn.close()
        fields = ('<label>Логин (кемінде 3 таңба)</label><input name="login" autofocus required minlength="3">'
                  '<label>Құпия сөз (кемінде 6 таңба)</label><input name="password" type="password" required minlength="6">'
                  '<label>Құпия сөзді қайталаңыз</label><input name="password2" type="password" required minlength="6">')
        return Response(layout(ctx, "Тіркелу", auth_card(
            ctx, "Тіркелу", fields, "Тіркелу", 'Аккаунтыңыз бар ма? <a href="/login">Кіру</a>')))

    # төменде тек кірген пайдаланушылар
    if not user:
        return redirect("/login?next=" + quote(path))

    if path == "/logout" and method == "POST":
        ctx.logout()
        return redirect("/login")

    if path == "/":
        conn = get_db()
        counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}
        stats = conn.execute("""SELECT (SELECT COALESCE(SUM(amount),0) FROM payments) AS paid,
                                (SELECT COALESCE(SUM(approved_amount),0) FROM claims) AS approved,
                                (SELECT COUNT(*) FROM policies WHERE status='Белсенді') AS active""").fetchone()
        conn.close()
        cards = "".join(f'<a class="stat" href="/t/{k}"><b>{counts[k]}</b><span>{esc(t["title"])}</span></a>'
                        for k, t in TABLES.items())
        content = f"""<h1>Басты бет</h1><div class="grid">{cards}</div><h2>Қысқаша көрсеткіштер</h2>
<div class="grid"><div class="stat"><b>{stats["active"]}</b><span>Белсенді полистер</span></div>
<div class="stat"><b>{money(stats["paid"])} ₸</b><span>Түскен сыйлықақы</span></div>
<div class="stat"><b>{money(stats["approved"])} ₸</b><span>Бекітілген төлемдер</span></div></div>
<p class="muted" style="margin-top:24px">Сайт арқылы енгізілген барлық жаңа деректер базаға (insurance.db) сақталады
және «жаңа_деректер.csv» файлына тіркеледі.</p>"""
        return Response(layout(ctx, "Басты бет", content))

    if path == "/reports":
        return Response(layout(ctx, "Есептер", page_reports()))

    if path == "/users":
        if user["role"] != "admin":
            return message_page(ctx, 403, "Рұқсат жоқ", "Бұл бетке тек әкімші кіре алады.")
        conn = get_db()
        rows = conn.execute("SELECT id, login, role, created_at FROM users ORDER BY id").fetchall()
        conn.close()
        table = simple_table(["№", "Логин", "Рөлі", "Тіркелген уақыты"],
                             [[r["id"], esc(r["login"]), "Әкімші" if r["role"] == "admin" else "Пайдаланушы",
                               esc(r["created_at"])] for r in rows])
        return Response(layout(ctx, "Пайдаланушылар", f"<h1>Пайдаланушылар</h1>{table}"))

    if path == "/password":
        if method == "POST":
            old, new, new2 = ctx.form.get("old", ""), ctx.form.get("new", ""), ctx.form.get("new2", "")
            conn = get_db()
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
            if not verify_password(old, row["password_hash"]):
                flash(ctx, "error", "Ескі құпия сөз қате.")
            elif len(new) < 6 or new != new2:
                flash(ctx, "error", "Жаңа құпия сөз кемінде 6 таңба болуы және екі рет бірдей жазылуы керек.")
            else:
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), user["id"]))
                conn.commit()
                conn.close()
                flash(ctx, "ok", "Құпия сөз өзгертілді.")
                return redirect("/")
            conn.close()
        content = f"""<h1>Құпия сөзді өзгерту</h1><div class="card form"><form method="post">{csrf_field(ctx)}
<label>Ескі құпия сөз</label><input name="old" type="password" required>
<label>Жаңа құпия сөз</label><input name="new" type="password" required minlength="6">
<label>Жаңа құпия сөзді қайталаңыз</label><input name="new2" type="password" required minlength="6">
<p><button class="btn">Сақтау</button> <a class="btn sec" href="/">Болдырмау</a></p></form></div>"""
        return Response(layout(ctx, "Құпия сөз", content))

    match = re.fullmatch(r"/t/(\w+)(?:/(new)|/(\d{1,9})/(edit|delete))?", path)
    if match and match.group(1) in TABLES:
        table = match.group(1)
        cfg = TABLES[table]
        is_new, rid, action = match.group(2), match.group(3), match.group(4)
        return handle_table(ctx, table, cfg, is_new, int(rid) if rid else None, action)

    return message_page(ctx, 404, "Табылмады", "Мұндай бет немесе жазба жоқ.")


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def handle_table(ctx, table, cfg, is_new, rid, action):
    user, method = ctx.session["user"], ctx.method
    conn = get_db()
    try:
        if not is_new and not rid:  # тізім
            rows = conn.execute(cfg["list_sql"]).fetchall()
            q = ctx.query.get("q", "").strip()
            if q:
                rows = [r for r in rows if any(q.lower() in str(v).lower() for v in tuple(r) if v is not None)]
            return Response(layout(ctx, cfg["title"], render_list(ctx, table, cfg, rows, q)))

        row = None
        if rid:
            row = conn.execute(f"SELECT * FROM {table} WHERE id = ?", (rid,)).fetchone()
            if row is None:
                return message_page(ctx, 404, "Табылмады", "Мұндай жазба жоқ.")

        if action == "delete":
            if method != "POST":
                return redirect(f"/t/{table}")
            if user["role"] != "admin":
                return message_page(ctx, 403, "Рұқсат жоқ", "Жоюды тек әкімші жасай алады.")
            try:
                conn.execute(f"DELETE FROM {table} WHERE id = ?", (rid,))
                conn.commit()
                log_event("delete", table, rid, user["login"], dict(row))
                flash(ctx, "ok", f"{cfg['single'].capitalize()} жойылды.")
            except sqlite3.DatabaseError as e:
                conn.rollback()
                flash(ctx, "error", friendly_error(e))
            return redirect(f"/t/{table}")

        values = dict(row) if row else {}
        if method == "POST":
            try:
                new = parse_values(cfg, ctx.form)
                validate_business_rules(conn, table, new, rid)
                if row:
                    sets = ", ".join(f"{k} = ?" for k in new)
                    conn.execute(f"UPDATE {table} SET {sets} WHERE id = ?", [*new.values(), rid])
                    conn.commit()
                    log_event("edit", table, rid, user["login"], new)
                    flash(ctx, "ok", f"{cfg['single'].capitalize()} жаңартылды.")
                else:
                    cur = conn.execute(
                        f"INSERT INTO {table} ({', '.join(new)}) VALUES ({', '.join('?' * len(new))})",
                        list(new.values()))
                    conn.commit()
                    log_event("add", table, cur.lastrowid, user["login"], new)
                    flash(ctx, "ok", f"Жаңа {cfg['single']} қосылды және «{LOG_FILE.name}» файлына жазылды.")
                return redirect(f"/t/{table}")
            except ValueError as e:
                flash(ctx, "error", str(e))
            except sqlite3.DatabaseError as e:
                conn.rollback()
                flash(ctx, "error", friendly_error(e))
            values = {k: ctx.form.get(k, "") for k, *_ in cfg["fields"]}
        return Response(layout(ctx, cfg["title"], render_form(ctx, table, cfg, values, editing=bool(row))))
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "InsuranceSite/1.0"

    def handle_request(self, method):
        if method == "GET" and self.path.startswith("/static/"):
            self.send_static()
        else:
            self.send_page(method)

    def send_page(self, method):
        try:
            ctx = Context(self, method)
            resp = route(ctx)
        except Exception as e:  # сервер құламауы үшін
            print(f"[қате] {self.path}: {e!r}")
            self.write_response(None, Response(
                '<!doctype html><meta charset="utf-8"><title>Қате</title>'
                '<h1>Ішкі қате</h1><p>Сұранысты өңдеу кезінде қате болды. <a href="/">Басты бетке</a></p>', 500))
        else:
            self.write_response(ctx, resp)

    def write_response(self, ctx, resp):
        data = resp.body.encode("utf-8")
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.content_type)
        if resp.location:
            self.send_header("Location", resp.location)
        if ctx is not None and ctx.new_cookie:
            self.send_header("Set-Cookie", f"sid={ctx.sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_static(self):
        name = os.path.basename(urlparse(self.path).path)
        file = BASE_DIR / "static" / name
        if file.is_file():
            data = file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/css; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404, "Not found")

    # noinspection PyPep8Naming
    def do_GET(self):
        self.handle_request("GET")

    # noinspection PyPep8Naming
    def do_POST(self):
        self.handle_request("POST")

    def log_message(self, fmt, *args):
        print(f"[{datetime.now():%H:%M:%S}] {self.address_string()} {fmt % args}")


def main():
    for stream in (sys.stdout, sys.stderr):  # Windows консолінде қазақ әріптері қате бермеуі үшін
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    init_db()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    address = f"{host}:{port}"
    print("Сайт іске қосылды: " + "http" + "://" + address + "   (тоқтату: Ctrl+C)")
    try:
        # noinspection PyTypeChecker
        server = ThreadingHTTPServer((host, port), Handler)
    except OSError as e:
        print(f"Сайтты іске қосу мүмкін болмады ({e}). Порт {port} бос емес болуы мүмкін: "
              "бұрынғы Run терезесін тоқтатыңыз немесе басқа порт беріңіз (мысалы, PORT=5001).")
        return
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nСайт тоқтатылды.")


if __name__ == "__main__":
    main()
