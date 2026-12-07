"""Деректер базасы: SQLite схемасы, қосылу және бастапқы (сынақ) деректер."""
import hashlib
import hmac
import secrets
import sqlite3
from datetime import date, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "insurance.db"

KZ_ALPHABET = "АӘБВГҒДЕЁЖЗИЙКҚЛМНҢОӨПРСТУҰҮФХҺЦЧШЩЪЫІЬЭЮЯ"
_KZ_ORDER = {ch: i for i, ch in enumerate(KZ_ALPHABET)}


def _kazakh_key(s):
    return [_KZ_ORDER.get(ch.upper(), 100 + ord(ch.upper())) for ch in (s or "")]


def _kazakh_collation(a, b):
    ka, kb = _kazakh_key(a), _kazakh_key(b)
    return (ka > kb) - (ka < kb)


def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return f"pbkdf2${salt}${digest}"


def verify_password(password, stored):
    try:
        _, salt, digest = stored.split("$")
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return hmac.compare_digest(check, digest)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.create_collation("KAZAKH", _kazakh_collation)
    return conn


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    login TEXT NOT NULL UNIQUE CHECK (length(login) >= 3),
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    iin TEXT NOT NULL UNIQUE CHECK (length(iin) = 12 AND iin NOT GLOB '*[^0-9]*'),
    birth_date TEXT NOT NULL CHECK (date(birth_date) IS birth_date),
    phone TEXT,
    email TEXT,
    city TEXT
);

CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    phone TEXT,
    hire_date TEXT NOT NULL CHECK (date(hire_date) IS hire_date),
    commission_rate REAL NOT NULL CHECK (commission_rate >= 0 AND commission_rate <= 100)
);

CREATE TABLE IF NOT EXISTS insurance_types (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL CHECK (category IN ('Міндетті', 'Ерікті')),
    base_tariff REAL NOT NULL CHECK (base_tariff > 0)
);

CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY,
    policy_number TEXT NOT NULL UNIQUE,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
    agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    type_id INTEGER NOT NULL REFERENCES insurance_types(id) ON DELETE RESTRICT,
    insured_sum INTEGER NOT NULL CHECK (insured_sum > 0),
    premium INTEGER NOT NULL CHECK (premium > 0),
    start_date TEXT NOT NULL CHECK (date(start_date) IS start_date),
    end_date TEXT NOT NULL CHECK (date(end_date) IS end_date),
    status TEXT NOT NULL DEFAULT 'Белсенді' CHECK (status IN ('Белсенді', 'Аяқталды', 'Тоқтатылды')),
    CHECK (end_date > start_date)
);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY,
    policy_id INTEGER NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
    payment_date TEXT NOT NULL CHECK (date(payment_date) IS payment_date),
    amount INTEGER NOT NULL CHECK (amount > 0),
    method TEXT NOT NULL CHECK (method IN ('Карта', 'Қолма-қол', 'Банк аударымы'))
);

CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY,
    policy_id INTEGER NOT NULL REFERENCES policies(id) ON DELETE RESTRICT,
    claim_date TEXT NOT NULL CHECK (date(claim_date) IS claim_date),
    description TEXT NOT NULL,
    claimed_amount INTEGER NOT NULL CHECK (claimed_amount > 0),
    approved_amount INTEGER CHECK (approved_amount >= 0),
    status TEXT NOT NULL DEFAULT 'Қаралуда' CHECK (status IN ('Қаралуда', 'Бекітілді', 'Қабылданбады')),
    CHECK (approved_amount IS NULL OR approved_amount <= claimed_amount)
);

CREATE INDEX IF NOT EXISTS idx_policies_client ON policies(client_id);
CREATE INDEX IF NOT EXISTS idx_policies_agent ON policies(agent_id);
CREATE INDEX IF NOT EXISTS idx_policies_end ON policies(end_date);
CREATE INDEX IF NOT EXISTS idx_payments_policy ON payments(policy_id);
CREATE INDEX IF NOT EXISTS idx_claims_policy ON claims(policy_id);
"""


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.execute("INSERT INTO users (login, password_hash, role) VALUES (?,?,'admin')",
                     ("admin", hash_password("admin123")))
    if conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0] == 0:
        _seed(conn)
    conn.commit()
    conn.close()


# noinspection SqlNoDataSourceInspection,SqlResolve,SqlDialectInspection
def _seed(conn):
    """Сынақ деректері (ойдан құрылған): 12 клиент, 5 агент, 6 түр, 21 полис, 24 төлем, 8 өтініш."""
    today = date.today()

    def d(shift_days):
        return (today + timedelta(days=shift_days)).isoformat()

    clients = [
        ("Ахметов Нұрлан Серікұлы", "900315300121", "1990-03-15", "+7 701 111 22 01", "nurlan.a@mail.kz", "Астана"),
        ("Жұмабаева Айгүл Бақытқызы", "920722400234", "1992-07-22", "+7 702 222 33 02", "aigul.zh@mail.kz", "Алматы"),
        ("Исмаилов Ержан Талғатұлы", "850110300345", "1985-01-10", "+7 705 333 44 03", "erzhan.i@mail.kz", "Қызылорда"),
        ("Нұрғалиева Динара Асқарқызы", "980504400456", "1998-05-04", "+7 707 444 55 04", "dinara.n@mail.kz", "Шымкент"),
        ("Омаров Бауыржан Мұратұлы", "780930300567", "1978-09-30", "+7 708 555 66 05", "bauyrzhan.o@mail.kz", "Астана"),
        ("Сәрсенбаев Асқар Ермекұлы", "881218300678", "1988-12-18", "+7 700 666 77 06", "askar.s@mail.kz", "Алматы"),
        ("Әбдірахман Мадина Нұрланқызы", "010226400789", "2001-02-26", "+7 747 777 88 07", "madina.a@mail.kz", "Қарағанды"),
        ("Ғалымова Сая Қайратқызы", "950811400890", "1995-08-11", "+7 771 888 99 08", "saya.g@mail.kz", "Қызылорда"),
        ("Қасымов Тимур Дәулетұлы", "830427300901", "1983-04-27", "+7 775 999 00 09", "timur.k@mail.kz", "Атырау"),
        ("Төлеубаева Әсел Омарқызы", "940619400012", "1994-06-19", "+7 776 123 45 10", "asel.t@mail.kz", "Астана"),
        ("Уәлиев Данияр Болатұлы", "910303300123", "1991-03-03", "+7 777 234 56 11", "daniyar.u@mail.kz", "Шымкент"),
        ("Еркінов Марат Жандосұлы", "870715300234", "1987-07-15", "+7 778 345 67 12", "marat.e@mail.kz", "Алматы"),
    ]
    agents = [
        ("Байжанов Руслан Әлиұлы", "+7 701 000 11 01", "2018-02-01", 8.0),
        ("Сейітқызы Томирис", "+7 702 000 22 02", "2019-06-17", 7.5),
        ("Қалиев Арман Ғабитұлы", "+7 705 000 33 03", "2020-09-01", 7.0),
        ("Мұхамеджанова Лаура", "+7 707 000 44 04", "2022-01-10", 6.5),
        ("Тоқтаров Ернар Сағатұлы", "+7 708 000 55 05", "2023-04-03", 6.0),
    ]
    types = [
        ("АҚЖС (автокөлік жауапкершілігі)", "Міндетті", 0.8),
        ("КАСКО", "Ерікті", 4.5),
        ("Мүлікті сақтандыру", "Ерікті", 1.2),
        ("Жол жүру кезіндегі сақтандыру", "Ерікті", 0.6),
        ("Жазатайым оқиғадан сақтандыру", "Ерікті", 0.9),
        ("Өмірді сақтандыру", "Ерікті", 2.5),
    ]
    conn.executemany("INSERT INTO clients (full_name,iin,birth_date,phone,email,city) VALUES (?,?,?,?,?,?)", clients)
    conn.executemany("INSERT INTO agents (full_name,phone,hire_date,commission_rate) VALUES (?,?,?,?)", agents)
    conn.executemany("INSERT INTO insurance_types (name,category,base_tariff) VALUES (?,?,?)", types)

    # (клиент, агент, түр, сома, басталуы (күн ығысуы), ұзақтығы, мәртебе)
    pol = [
        (1, 1, 2, 8_000_000, -330, 365, "Белсенді"), (2, 2, 1, 5_000_000, -200, 365, "Белсенді"),
        (3, 3, 3, 12_000_000, -150, 365, "Белсенді"), (4, 1, 5, 3_000_000, -120, 365, "Белсенді"),
        (5, 4, 6, 20_000_000, -300, 730, "Белсенді"), (6, 5, 2, 9_500_000, -90, 365, "Белсенді"),
        (7, 2, 4, 2_000_000, -60, 180, "Белсенді"), (8, 3, 1, 5_000_000, -45, 365, "Белсенді"),
        (9, 1, 3, 15_000_000, -250, 365, "Белсенді"), (10, 4, 5, 4_000_000, -30, 365, "Белсенді"),
        (11, 5, 2, 7_200_000, -310, 365, "Белсенді"), (12, 2, 6, 25_000_000, -400, 1095, "Белсенді"),
        (1, 3, 3, 10_000_000, -100, 365, "Белсенді"), (3, 1, 1, 5_000_000, -280, 365, "Белсенді"),
        (5, 5, 5, 3_500_000, -20, 365, "Белсенді"), (9, 4, 2, 11_000_000, -170, 365, "Белсенді"),
        (8, 2, 4, 1_500_000, -140, 160, "Белсенді"),
        (2, 1, 1, 5_000_000, -500, 365, "Аяқталды"), (6, 3, 3, 8_000_000, -520, 365, "Аяқталды"),
        (10, 5, 4, 1_800_000, -400, 120, "Аяқталды"),
        (4, 2, 2, 6_000_000, -200, 365, "Тоқтатылды"),
    ]
    policies = []
    for i, (c, a, t, s, off, dur, st) in enumerate(pol, 1):
        tariff = types[t - 1][2]
        premium = int(round(s * tariff / 100, -3)) or 1000
        policies.append((f"POL-{today.year}-{i:04d}", c, a, t, s, premium, d(off), d(off + dur), st))
    conn.executemany("""INSERT INTO policies (policy_number,client_id,agent_id,type_id,insured_sum,premium,
                        start_date,end_date,status) VALUES (?,?,?,?,?,?,?,?,?)""", policies)

    methods = ["Карта", "Қолма-қол", "Банк аударымы"]
    pay_plan = [(i, 1.0) for i in range(1, 16)]
    pay_plan += [(16, .5), (16, .5), (17, .5), (17, .5), (18, .5), (18, .5)]
    pay_plan += [(19, .5), (20, 1.0), (21, .25)]
    pay_rows = []
    for n, (pid, frac) in enumerate(pay_plan):
        prem, start = policies[pid - 1][5], pol[pid - 1][4]
        shift = 10 if frac == 1.0 else (10 if n % 2 == 0 else 100)
        pay_rows.append((pid, d(min(start + shift, -1)), int(prem * frac), methods[n % 3]))
    conn.executemany("INSERT INTO payments (policy_id,payment_date,amount,method) VALUES (?,?,?,?)", pay_rows)

    claims = [
        (1, 100, "Жол-көлік оқиғасы, алдыңғы бампер зақымдалды", 650_000, 600_000, "Бекітілді"),
        (2, 80, "Көлікке екінші тарап соқты", 400_000, 400_000, "Бекітілді"),
        (3, 60, "Көрші пәтерден су ақты", 900_000, None, "Қаралуда"),
        (4, 50, "Спорт кезінде қол сынды", 350_000, 300_000, "Бекітілді"),
        (6, 40, "Бүйір айна және есік зақымдалды", 520_000, 0, "Қабылданбады"),
        (9, 120, "Үйдің шатыры жел әсерінен зақымданды", 1_400_000, 1_200_000, "Бекітілді"),
        (11, 200, "Көлік ұрлану әрекеті, құлып бұзылды", 300_000, None, "Қаралуда"),
        (14, 150, "Жол-көлік оқиғасы", 700_000, 0, "Қабылданбады"),
    ]
    rows = []
    for pid, shift, desc, cl, ap, st in claims:
        start = pol[pid - 1][4]
        rows.append((pid, d(min(start + shift, -1)), desc, cl, ap, st))
    conn.executemany("""INSERT INTO claims (policy_id,claim_date,description,claimed_amount,approved_amount,status)
                        VALUES (?,?,?,?,?,?)""", rows)
