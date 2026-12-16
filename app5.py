import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import (
    Flask, abort, flash, redirect, render_template_string,
    request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash


app = Flask(__name__)

app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "local-development-key-change-me"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

DATABASE_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(os.path.dirname(__file__), "instance", "meetups.sqlite3")
)

os.makedirs(os.path.dirname(os.path.abspath(DATABASE_PATH)), exist_ok=True)


def connect_db():
    db = sqlite3.connect(DATABASE_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db():
    with closing(connect_db()) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                creator_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                city TEXT NOT NULL,
                location TEXT NOT NULL,
                description TEXT NOT NULL,
                starts_at_utc TEXT NOT NULL,
                timezone TEXT NOT NULL,
                max_participants INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS participants (
                event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                PRIMARY KEY (event_id, user_id)
            );

            CREATE INDEX IF NOT EXISTS idx_events_starts_at
                ON events(starts_at_utc);
        """)
        db.commit()


init_db()


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None

    with closing(connect_db()) as db:
        return db.execute(
            "SELECT id, username, email FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        sent_token = request.form.get("csrf_token", "")
        saved_token = session.get("csrf_token", "")

        if (
            not saved_token
            or not sent_token
            or not secrets.compare_digest(sent_token, saved_token)
        ):
            abort(400, description="Форма устарела. Обновите страницу и попробуйте снова.")


@app.context_processor
def add_template_helpers():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return {
        "csrf_token": session["csrf_token"],
        "user": current_user(),
    }


PAGE = """
<!doctype html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Вместе — найди компанию для занятий</title>
    <meta name="description" content="Найди людей для пробежки, настольных игр, изучения языков и других занятий. Создавай встречи и присоединяйся к ним.">
    <meta name="robots" content="index,follow">
    <style>
        :root {
            color-scheme: light;
            --ink: #20283a;
            --muted: #657087;
            --brand: #5d55df;
            --line: #e7e9f0;
            --bg: #f6f7fb;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            color: var(--ink);
            background: var(--bg);
            font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
        }
        a { color: var(--brand); }
        header {
            background: white;
            border-bottom: 1px solid var(--line);
        }
        .topbar, main, footer {
            width: min(1050px, calc(100% - 32px));
            margin: auto;
        }
        .topbar {
            min-height: 68px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
        }
        .brand {
            color: var(--ink);
            text-decoration: none;
            font-size: 22px;
            font-weight: 800;
        }
        .topbar nav { display: flex; align-items: center; gap: 14px; }
        main { padding: 34px 0 50px; }
        h1 { font-size: clamp(30px, 5vw, 46px); line-height: 1.12; margin: 0 0 12px; }
        h2 { margin-top: 0; }
        .intro { color: var(--muted); max-width: 680px; }
        .layout {
            display: grid;
            grid-template-columns: minmax(0, 1.5fr) minmax(280px, .8fr);
            gap: 22px;
            align-items: start;
            margin-top: 28px;
        }
        .card, .event {
            background: white;
            border: 1px solid var(--line);
            border-radius: 16px;
            padding: 22px;
            box-shadow: 0 5px 20px #22263a08;
        }
        .event { margin-bottom: 14px; }
        .event h3 { margin: 0 0 7px; font-size: 21px; }
        .meta, .muted { color: var(--muted); }
        .meta { font-size: 14px; margin: 5px 0; }
        .description { white-space: pre-wrap; }
        label { display: block; font-weight: 650; margin: 13px 0 5px; }
        input, textarea, select {
            width: 100%;
            padding: 11px 12px;
            border: 1px solid #d9dce6;
            border-radius: 9px;
            font: inherit;
            background: white;
        }
        textarea { min-height: 90px; resize: vertical; }
        button, .button {
            display: inline-block;
            padding: 10px 15px;
            border: 0;
            border-radius: 9px;
            background: var(--brand);
            color: white;
            font: inherit;
            font-weight: 700;
            text-decoration: none;
            cursor: pointer;
        }
        button:disabled { background: #9da2b3; cursor: default; }
        .secondary { background: #ecebff; color: #3932a7; }
        .inline { display: inline; }
        .inline button { margin-top: 10px; }
        .search {
            display: grid;
            grid-template-columns: 1fr auto;
            gap: 8px;
            margin: 20px 0;
        }
        .flash {
            padding: 12px 15px;
            margin: 12px 0;
            background: #eeedff;
            border-radius: 10px;
        }
        .empty { padding: 24px; color: var(--muted); background: white; border-radius: 12px; }
        footer { color: var(--muted); padding: 0 0 30px; font-size: 14px; }
        @media (max-width: 760px) {
            .layout { grid-template-columns: 1fr; }
            .topbar { align-items: flex-start; padding: 14px 0; }
            .topbar nav { flex-wrap: wrap; justify-content: flex-end; }
        }
    </style>
</head>
<body>
<header>
    <div class="topbar">
        <a class="brand" href="{{ url_for('home') }}">Вместе</a>
        <nav>
            {% if user %}
                <span>Привет, {{ user["username"] }}</span>
                <form class="inline" method="post" action="{{ url_for('logout') }}">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                    <button class="secondary" type="submit">Выйти</button>
                </form>
            {% else %}
                <a href="{{ url_for('register') }}">Регистрация</a>
                <a href="{{ url_for('login') }}">Войти</a>
            {% endif %}
        </nav>
    </div>
</header>

<main>
    {% with messages = get_flashed_messages() %}
        {% for message in messages %}
            <div class="flash">{{ message }}</div>
        {% endfor %}
    {% endwith %}

    {% if mode == "register" %}
        <section class="card" style="max-width: 520px; margin: auto">
            <h1>Регистрация</h1>
            <p class="muted">Создай аккаунт, чтобы организовывать встречи и присоединяться к ним.</p>
            <form method="post" action="{{ url_for('register') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <label for="username">Имя пользователя</label>
                <input id="username" name="username" required minlength="3" maxlength="24"
                       pattern="[A-Za-z0-9_.-]+" autocomplete="username"
                       placeholder="Например, alex_22">
                <label for="email">Email</label>
                <input id="email" name="email" type="email" required maxlength="254"
                       autocomplete="email" placeholder="you@example.com">
                <label for="password">Пароль — не менее 10 символов</label>
                <input id="password" name="password" type="password" required minlength="10"
                       maxlength="256" autocomplete="new-password">
                <p><button type="submit">Создать аккаунт</button></p>
            </form>
            <p>Уже зарегистрирован? <a href="{{ url_for('login') }}">Войти</a></p>
        </section>

    {% elif mode == "login" %}
        <section class="card" style="max-width: 520px; margin: auto">
            <h1>Вход</h1>
            <form method="post" action="{{ url_for('login') }}">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <label for="email">Email</label>
                <input id="email" name="email" type="email" required autocomplete="email">
                <label for="password">Пароль</label>
                <input id="password" name="password" type="password" required
                       autocomplete="current-password">
                <p><button type="submit">Войти</button></p>
            </form>
            <p>Нет аккаунта? <a href="{{ url_for('register') }}">Зарегистрироваться</a></p>
        </section>

    {% else %}
        <h1>Найди компанию для любимого занятия</h1>
        <p class="intro">
            Пробежка, настольные игры, изучение языка или новое хобби —
            создавай встречи в своём городе и знакомься с людьми со всего мира.
        </p>

        <form class="search" method="get" action="{{ url_for('home') }}">
            <input name="q" value="{{ query }}" aria-label="Поиск"
                   placeholder="Поиск по занятию, городу или месту">
            <button type="submit">Найти</button>
        </form>

        <div class="layout">
            <section>
                <h2>Предстоящие встречи</h2>
                {% if events %}
                    {% for event in events %}
                        <article class="event">
                            <h3>{{ event["title"] }}</h3>
                            <div class="meta">
                                {{ event["category"] }} · {{ event["city"] }}
                            </div>
                            <div class="meta">
                                {{ event["local_time"] }} ({{ event["timezone"] }})
                            </div>
                            <div class="meta">
                                Место: {{ event["location"] }}
                            </div>
                            <p class="description">{{ event["description"] }}</p>
                            <div class="meta">
                                Организатор: {{ event["organizer"] }} ·
                                Участников: {{ event["participant_count"] }}/{{ event["max_participants"] }}
                            </div>

                            {% if user %}
                                {% if event["is_full"] %}
                                    <button type="button" disabled>Мест нет</button>
                                {% elif event["is_joined"] %}
                                    <button type="button" class="secondary" disabled>Вы уже записаны</button>
                                {% else %}
                                    <form class="inline" method="post"
                                          action="{{ url_for('join_event', event_id=event['id']) }}">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                                        <button type="submit">Присоединиться</button>
                                    </form>
                                {% endif %}
                            {% else %}
                                <p><a href="{{ url_for('login') }}">Войди</a>, чтобы присоединиться</p>
                            {% endif %}
                        </article>
                    {% endfor %}
                {% else %}
                    <div class="empty">Встреч пока нет. Можно создать первую!</div>
                {% endif %}
            </section>

            <aside class="card">
                {% if user %}
                    <h2>Создать встречу</h2>
                    <form method="post" action="{{ url_for('create_event') }}">
                        <input type="hidden" name="csrf_token" value="{{ csrf_token }}">

                        <label for="title">Название</label>
                        <input id="title" name="title" required maxlength="100"
                               placeholder="Например, вечер настольных игр">

                        <label for="category">Занятие</label>
                        <input id="category" name="category" required maxlength="50"
                               placeholder="Бег, языки, настольные игры">

                        <label for="city">Город и страна</label>
                        <input id="city" name="city" required maxlength="100"
                               placeholder="Тбилиси, Грузия">

                        <label for="location">Место встречи</label>
                        <input id="location" name="location" required maxlength="200"
                               placeholder="Парк, кафе или ссылка на онлайн-встречу">

                        <label for="starts_at">Дата и местное время</label>
                        <input id="starts_at" name="starts_at" type="datetime-local" required>

                        <label for="timezone">Часовой пояс организатора</label>
                        <input id="timezone" name="timezone" required maxlength="60"
                               value="UTC" placeholder="Например, Europe/Moscow">
                        <small class="muted">Используй название из базы IANA, например Europe/Paris или Asia/Tokyo.</small>

                        <label for="max_participants">Всего участников, включая организатора</label>
                        <input id="max_participants" name="max_participants" type="number"
                               min="2" max="100" value="6" required>

                        <label for="description">Описание</label>
                        <textarea id="description" name="description" required maxlength="2000"
                                  placeholder="Расскажи, что планируете делать"></textarea>

                        <p><button type="submit">Опубликовать</button></p>
                    </form>
                {% else %}
                    <h2>Организуй свою встречу</h2>
                    <p class="muted">Зарегистрируйся, чтобы создать событие и собирать участников.</p>
                    <a class="button" href="{{ url_for('register') }}">Создать аккаунт</a>
                {% endif %}
            </aside>
        </div>
    {% endif %}
</main>

<footer>
    Вместе — встречи и занятия по интересам.
</footer>
</body>
</html>
"""


@app.route("/")
def home():
    query = request.args.get("q", "").strip()[:100]
    user = current_user()
    user_id = user["id"] if user else -1
    search = f"%{query}%"
    now = datetime.now(timezone.utc).isoformat()

    with closing(connect_db()) as db:
        rows = db.execute("""
            SELECT
                e.*,
                u.username AS organizer,
                COUNT(p.user_id) AS participant_count,
                EXISTS (
                    SELECT 1 FROM participants mine
                    WHERE mine.event_id = e.id AND mine.user_id = ?
                ) AS is_joined
            FROM events e
            JOIN users u ON u.id = e.creator_id
            LEFT JOIN participants p ON p.event_id = e.id
            WHERE e.starts_at_utc >= ?
              AND (
                  ? = ''
                  OR e.title LIKE ?
                  OR e.category LIKE ?
                  OR e.city LIKE ?
                  OR e.location LIKE ?
                  OR e.description LIKE ?
              )
            GROUP BY e.id
            ORDER BY e.starts_at_utc
            LIMIT 100
        """, (user_id, now, query, search, search, search, search, search)).fetchall()

    events = []
    for row in rows:
        event = dict(row)
        try:
            local_dt = datetime.fromisoformat(event["starts_at_utc"]).astimezone(
                ZoneInfo(event["timezone"])
            )
            event["local_time"] = local_dt.strftime("%Y-%m-%d %H:%M")
        except (ValueError, ZoneInfoNotFoundError):
            event["local_time"] = event["starts_at_utc"]

        event["is_full"] = event["participant_count"] >= event["max_participants"]
        events.append(event)

    return render_template_string(
        PAGE, mode="home", events=events, query=query
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username):
            flash("Имя: 3–24 символа, латинские буквы, цифры, точка, дефис или подчёркивание.")
            return redirect(url_for("register"))

        if len(email) > 254 or "@" not in email or "." not in email.rsplit("@", 1)[-1]:
            flash("Проверь адрес электронной почты.")
            return redirect(url_for("register"))

        if len(password) < 10 or len(password) > 256:
            flash("Пароль должен содержать от 10 до 256 символов.")
            return redirect(url_for("register"))

        with closing(connect_db()) as db:
            try:
                cursor = db.execute("""
                    INSERT INTO users (username, email, password_hash, created_at)
                    VALUES (?, ?, ?, ?)
                """, (
                    username,
                    email,
                    generate_password_hash(password),
                    datetime.now(timezone.utc).isoformat(),
                ))
                db.commit()
                session.clear()
                session["user_id"] = cursor.lastrowid
                flash("Аккаунт создан. Добро пожаловать!")
                return redirect(url_for("home"))
            except sqlite3.IntegrityError:
                db.rollback()
                flash("Такое имя пользователя или email уже зарегистрированы.")

    return render_template_string(PAGE, mode="register", events=[], query="")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("home"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with closing(connect_db()) as db:
            account = db.execute(
                "SELECT id, password_hash FROM users WHERE email = ?",
                (email,)
            ).fetchone()

        if account and check_password_hash(account["password_hash"], password):
            session.clear()
            session["user_id"] = account["id"]
            flash("Вы вошли в аккаунт.")
            return redirect(url_for("home"))

        flash("Неверный email или пароль.")
    return render_template_string(PAGE, mode="login", events=[], query="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Вы вышли из аккаунта.")
    return redirect(url_for("home"))


@app.route("/events/create", methods=["POST"])
def create_event():
    user = current_user()
    if not user:
        flash("Сначала войди в аккаунт.")
        return redirect(url_for("login"))

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "").strip()
    city = request.form.get("city", "").strip()
    location = request.form.get("location", "").strip()
    description = request.form.get("description", "").strip()
    timezone_name = request.form.get("timezone", "").strip()
    starts_at = request.form.get("starts_at", "").strip()

    try:
        max_participants = int(request.form.get("max_participants", ""))
    except ValueError:
        max_participants = 0

    if not all([title, category, city, location, description, timezone_name, starts_at]):
        flash("Заполни все поля встречи.")
        return redirect(url_for("home"))

    if (
        len(title) > 100 or len(category) > 50 or len(city) > 100
        or len(location) > 200 or len(description) > 2000
    ):
        flash("Некоторые поля слишком длинные.")
        return redirect(url_for("home"))

    if not 2 <= max_participants <= 100:
        flash("Количество участников должно быть от 2 до 100.")
        return redirect(url_for("home"))

    try:
        zone = ZoneInfo(timezone_name)
        local_dt = datetime.fromisoformat(starts_at)
        if local_dt.tzinfo is None:
            local_dt = local_dt.replace(tzinfo=zone)
        event_utc = local_dt.astimezone(timezone.utc)
    except (ValueError, ZoneInfoNotFoundError):
        flash("Проверь дату и часовой пояс. Например: Europe/Moscow.")
        return redirect(url_for("home"))

    if event_utc <= datetime.now(timezone.utc):
        flash("Укажи дату и время в будущем.")
        return redirect(url_for("home"))

    with closing(connect_db()) as db:
        cursor = db.execute("""
            INSERT INTO events (
                creator_id, title, category, city, location, description,
                starts_at_utc, timezone, max_participants, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            user["id"], title, category, city, location, description,
            event_utc.isoformat(), timezone_name, max_participants,
            datetime.now(timezone.utc).isoformat(),
        ))
        event_id = cursor.lastrowid
        db.execute(
            "INSERT INTO participants (event_id, user_id) VALUES (?, ?)",
            (event_id, user["id"])
        )
        db.commit()

    flash("Встреча опубликована!")
    return redirect(url_for("home"))


@app.route("/events/<int:event_id>/join", methods=["POST"])
def join_event(event_id):
    user = current_user()
    if not user:
        flash("Чтобы присоединиться, войди в аккаунт.")
        return redirect(url_for("login"))

    with closing(connect_db()) as db:
        try:
            db.execute("BEGIN IMMEDIATE")

            event = db.execute(
                "SELECT id, creator_id, max_participants, starts_at_utc "
                "FROM events WHERE id = ?",
                (event_id,)
            ).fetchone()

            if not event:
                db.rollback()
                abort(404)

            if event["starts_at_utc"] <= datetime.now(timezone.utc).isoformat():
                db.rollback()
                flash("Эта встреча уже началась или прошла.")
                return redirect(url_for("home"))

            already_joined = db.execute(
                "SELECT 1 FROM participants WHERE event_id = ? AND user_id = ?",
                (event_id, user["id"])
            ).fetchone()

            if already_joined:
                db.rollback()
                flash("Ты уже записан на эту встречу.")
                return redirect(url_for("home"))

            count = db.execute(
                "SELECT COUNT(*) FROM participants WHERE event_id = ?",
                (event_id,)
            ).fetchone()[0]

            if count >= event["max_participants"]:
                db.rollback()
                flash("Свободных мест больше нет.")
                return redirect(url_for("home"))

            db.execute(
                "INSERT INTO participants (event_id, user_id) VALUES (?, ?)",
                (event_id, user["id"])
            )
            db.commit()
            flash("Ты присоединился к встрече!")

        except Exception:
            db.rollback()
            raise

    return redirect(url_for("home"))


@app.route("/robots.txt")
def robots():
    return (
        "User-agent: *\\n"
        "Allow: /\\n"
        f"Sitemap: {request.url_root.rstrip('/')}/sitemap.xml\\n",
        200,
        {"Content-Type": "text/plain; charset=utf-8"},
    )


@app.route("/sitemap.xml")
def sitemap():
    root = request.url_root.rstrip("/")
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"<url><loc>{root}/</loc></url>"
        f"<url><loc>{root}/register</loc></url>"
        "</urlset>"
    )
    return xml, 200, {"Content-Type": "application/xml; charset=utf-8"}


@app.route("/health")
def health():
    return "OK", 200


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
