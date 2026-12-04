import hmac
import os
import re
import secrets
import sqlite3
import math
import smtplib
import ssl
from email.message import EmailMessage
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "web" / "core" / "templates"),
    static_folder=str(BASE_DIR / "web" / "core" / "static"),
)
APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV in {"production", "prod"}
ALLOWED_HOSTS = tuple(
    host.strip().lower()
    for host in os.environ.get("ALLOWED_HOSTS", "").split(",")
    if host.strip()
)
RATE_LIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://").strip()
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", SMTP_USER).strip()
try:
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
except ValueError as exc:
    raise RuntimeError("SMTP_PORT debe ser un número válido.") from exc
SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "true").strip().lower() in {"1", "true", "yes", "on"}
if not 1 <= SMTP_PORT <= 65535:
    raise RuntimeError("SMTP_PORT debe estar entre 1 y 65535.")
if bool(SMTP_USER) != bool(SMTP_PASSWORD):
    raise RuntimeError("SMTP_USER y SMTP_PASSWORD deben configurarse juntos.")
if IS_PRODUCTION:
    if not ALLOWED_HOSTS or "*" in ALLOWED_HOSTS:
        raise RuntimeError("Configura ALLOWED_HOSTS con los nombres de dominio públicos.")
    if not RATE_LIMIT_STORAGE_URI.lower().startswith(("redis://", "rediss://")):
        raise RuntimeError("En producción, RATELIMIT_STORAGE_URI debe apuntar a Redis compartido.")
    if not SMTP_HOST or not SMTP_FROM or not (SMTP_USE_TLS or SMTP_PORT == 465):
        raise RuntimeError("Configura SMTP_HOST, SMTP_FROM y TLS para verificar correos en producción.")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
if not SECRET_KEY:
    if IS_PRODUCTION:
        raise RuntimeError("SECRET_KEY debe configurarse antes de iniciar en producción.")
    SECRET_KEY = secrets.token_urlsafe(48)
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY debe tener al menos 32 caracteres.")
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_PRODUCTION,
    SESSION_COOKIE_SAMESITE="Lax",
    PREFERRED_URL_SCHEME="https" if IS_PRODUCTION else "http",
)
if IS_PRODUCTION:
    app.config["TRUSTED_HOSTS"] = list(ALLOWED_HOSTS)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
DB_PATH = BASE_DIR / "instance" / "otakustore.db"
limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri=RATE_LIMIT_STORAGE_URI,
    default_limits=[],
)
email_verification_serializer = URLSafeTimedSerializer(app.secret_key)
EMAIL_VERIFICATION_MAX_AGE = 24 * 60 * 60
ADMIN_EMAIL = os.environ.get(
    "ADMIN_EMAIL", "" if IS_PRODUCTION else "admin@otakustore.local"
).strip().lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if not ADMIN_EMAIL:
    if IS_PRODUCTION:
        raise RuntimeError("ADMIN_EMAIL y ADMIN_PASSWORD son obligatorios en producción.")
    ADMIN_EMAIL = "admin@otakustore.local"
if not ADMIN_PASSWORD:
    if IS_PRODUCTION:
        raise RuntimeError("ADMIN_EMAIL y ADMIN_PASSWORD son obligatorios en producción.")
    ADMIN_PASSWORD = secrets.token_urlsafe(18)
    print(f"Contraseña temporal del administrador para desarrollo: {ADMIN_PASSWORD}")
if IS_PRODUCTION and len(ADMIN_PASSWORD) < 12:
    raise RuntimeError("ADMIN_PASSWORD debe tener al menos 12 caracteres en producción.")


def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": generate_csrf_token}


@app.before_request
def protect_state_changes():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(400, description="Token CSRF ausente o inválido.")


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if IS_PRODUCTION:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.before_request
def enforce_https_in_production():
    if IS_PRODUCTION and not request.is_secure:
        return redirect(request.url.replace("http://", "https://", 1), code=308)


def create_email_verification_token(customer_id, email):
    return email_verification_serializer.dumps(
        {"customer_id": customer_id, "email": email},
        salt="otakustore-email-verification",
    )


def is_valid_email(email):
    return len(email) <= 254 and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) is not None


def send_verification_email(email, verification_url):
    if not SMTP_HOST:
        if APP_ENV == "testing":
            app.logger.info("Skipping verification email in test environment.")
            return
        print(f"Enlace de verificación para {email}: {verification_url}")
        return

    message = EmailMessage()
    message["Subject"] = "Verifica tu cuenta de OtakuStore"
    message["From"] = SMTP_FROM
    message["To"] = email
    message.set_content(
        "Para verificar tu cuenta de OtakuStore, abre este enlace:\n\n"
        f"{verification_url}\n\n"
        "Si no solicitaste esta cuenta, puedes ignorar este mensaje."
    )
    smtp_class = smtplib.SMTP_SSL if SMTP_PORT == 465 else smtplib.SMTP
    smtp_options = {"context": ssl.create_default_context()} if SMTP_PORT == 465 else {}
    with smtp_class(SMTP_HOST, SMTP_PORT, timeout=15, **smtp_options) as smtp:
        if SMTP_PORT != 465 and SMTP_USE_TLS:
            smtp.starttls(context=ssl.create_default_context())
        if SMTP_USER:
            smtp.login(SMTP_USER, SMTP_PASSWORD)
        smtp.send_message(message)


def issue_verification_email(email, customer_id):
    token = create_email_verification_token(customer_id, email)
    verification_url = url_for("verify_account", token=token, _external=True)
    send_verification_email(email, verification_url)


def get_db():
    if "db" not in g:
        DB_PATH.parent.mkdir(exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS categories (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      category_id INTEGER,
      price REAL NOT NULL CHECK(price >= 0),
      stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
      image_url TEXT NOT NULL DEFAULT '',
      compare_price REAL NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1,
      FOREIGN KEY(category_id) REFERENCES categories(id)
    );
    CREATE TABLE IF NOT EXISTS customers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT NOT NULL DEFAULT '',
      address TEXT NOT NULL DEFAULT '',
      country TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL DEFAULT '',
      email_verified INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      status TEXT NOT NULL DEFAULT 'Recibido',
      total REAL NOT NULL CHECK(total >= 0),
      shipping REAL NOT NULL DEFAULT 0,
      country TEXT NOT NULL DEFAULT '',
      address TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      FOREIGN KEY(customer_id) REFERENCES customers(id)
    );
    CREATE TABLE IF NOT EXISTS order_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL CHECK(quantity > 0),
      unit_price REAL NOT NULL CHECK(unit_price >= 0),
      FOREIGN KEY(order_id) REFERENCES orders(id),
      FOREIGN KEY(product_id) REFERENCES products(id)
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS customer_addresses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id INTEGER NOT NULL,
      label TEXT NOT NULL DEFAULT 'Casa',
      country TEXT NOT NULL DEFAULT '',
      address TEXT NOT NULL,
      is_default INTEGER NOT NULL DEFAULT 0,
      FOREIGN KEY(customer_id) REFERENCES customers(id)
    );
    """)
    migrations = {
        "products": {"compare_price": "REAL NOT NULL DEFAULT 0"},
        "customers": {
            "address": "TEXT NOT NULL DEFAULT ''",
            "country": "TEXT NOT NULL DEFAULT ''",
            "password_hash": "TEXT NOT NULL DEFAULT ''",
            "email_verified": "INTEGER NOT NULL DEFAULT 0",
        },
        "orders": {
            "shipping": "REAL NOT NULL DEFAULT 0",
            "country": "TEXT NOT NULL DEFAULT ''",
            "address": "TEXT NOT NULL DEFAULT ''",
            "notes": "TEXT NOT NULL DEFAULT ''",
        },
    }
    for table, columns in migrations.items():
        existing = {row["name"] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
        for column, definition in columns.items():
            if column not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES ('store_name','OtakuStore')")
    db.execute("INSERT OR IGNORE INTO settings(key,value) VALUES ('social_handle','@otakustore')")
    db.commit()
    count = db.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
    if count == 0:
        categories = ["Figuras", "Manga", "Peluches", "Accesorios", "TCG"]
        db.executemany("INSERT INTO categories(name) VALUES (?)", [(x,) for x in categories])
        db.commit()
    count = db.execute("SELECT COUNT(*) FROM products").fetchone()[0]
    if count == 0:
        cat = {r["name"]: r["id"] for r in db.execute("SELECT * FROM categories").fetchall()}
        sample = [
            ("Figura Ryuk Coleccionable", "Figura coleccionable de anime con caja de exhibición.", cat["Figuras"], 24.99, 8, "/static/img/anime-figuras.jpg"),
            ("Figura Pokémon: Ash y starters", "Set de figuras de colección inspirado en aventuras Pokémon.", cat["Figuras"], 35.00, 6, "/static/img/pokemon-figuras.jpg"),
            ("Manga Demon Slayer Vol. 1", "Primer volumen de la edición coleccionable.", cat["Manga"], 9.50, 15, "/static/img/manga-volumen.jpg"),
            ("Peluche Piplup", "Peluche Pokémon suave de colección.", cat["Peluches"], 18.00, 5, "/static/img/peluche-pikachu.jpg"),
            ("Peluche Grotle", "Peluche Pokémon para completar tu colección.", cat["Peluches"], 14.00, 12, "/static/img/peluche-grotle.jpg"),
            ("Llavero Plush Anime", "Llavero de peluche con personajes anime.", cat["Accesorios"], 4.75, 20, "/static/img/llaveros-anime.jpg"),
            ("Camiseta Otaku", "Camiseta básica para combinar con tu estilo.", cat["Accesorios"], 16.50, 9, "/static/img/camiseta-otaku.jpg"),
            ("Cartas Pokémon TCG", "Cartas coleccionables Pokémon de segunda mano.", cat["TCG"], 6.25, 12, "/static/img/cartas-pokemon.jpg"),
            ("Caja TCG Legendario", "Caja con 36 sobres de cartas ficticias.", cat["TCG"], 42.00, 4, "/static/img/cartas-tcg.jpg"),
            ("Manga Naruto Edición 1", "Volumen clásico de colección ficticia.", cat["Manga"], 11.50, 10, "/static/img/manga-volumen.jpg"),
        ]
        db.executemany("INSERT INTO products(name,description,category_id,price,stock,image_url) VALUES (?,?,?,?,?,?)", sample)
        db.commit()
    migration = db.execute("SELECT value FROM settings WHERE key='local_images_migrated'").fetchone()
    if not migration:
        image_updates = {
            "Figura Nezuko Coleccionable": "/static/img/anime-figuras.jpg",
            "Figura de anime": "/static/img/anime-figuras.jpg",
            "Figura Ryuk Coleccionable": "/static/img/anime-figuras.jpg",
            "Figura Gojo Satoru": "/static/img/pokemon-figuras.jpg",
            "Figura Pokémon: Ash y starters": "/static/img/pokemon-figuras.jpg",
            "Manga Demon Slayer Vol. 1": "/static/img/manga-volumen.jpg",
            "Manga volumen 1": "/static/img/manga-volumen.jpg",
            "Peluche Totoro Grande": "/static/img/peluche-pikachu.jpg",
            "Peluche kawaii": "/static/img/peluche-grotle.jpg",
            "Peluche Kawaii Chibi": "/static/img/peluche-grotle.jpg",
            "Llavero Anime Premium": "/static/img/llaveros-anime.jpg",
            "Llavero otaku": "/static/img/llaveros-anime.jpg",
            "Gorra Otaku Bordada": "/static/img/camiseta-otaku.jpg",
            "Camiseta Otaku": "/static/img/camiseta-otaku.jpg",
            "Sobre TCG Elemental": "/static/img/cartas-pokemon.jpg",
            "Sobre TCG": "/static/img/cartas-pokemon.jpg",
            "Cartas Pokémon TCG": "/static/img/cartas-pokemon.jpg",
            "Caja TCG Legendario": "/static/img/cartas-pokemon.jpg",
            "Manga Naruto Edición 1": "/static/img/manga-volumen.jpg",
        }
        for name, image_url in image_updates.items():
            db.execute("UPDATE products SET image_url=? WHERE name=?", (image_url, name))
        db.execute("UPDATE products SET name='Figura Ryuk Coleccionable' WHERE name='Figura Nezuko Coleccionable'")
        db.execute("UPDATE products SET name='Figura Pokémon: Ash y starters' WHERE name='Figura Gojo Satoru'")
        db.execute("UPDATE products SET name='Peluche Piplup' WHERE name='Peluche Totoro Grande'")
        db.execute("UPDATE products SET name='Peluche Grotle' WHERE name IN ('Peluche kawaii','Peluche Kawaii Chibi')")
        db.execute("UPDATE products SET name='Llavero Plush Anime' WHERE name IN ('Llavero Anime Premium','Llavero otaku')")
        db.execute("UPDATE products SET name='Camiseta Otaku' WHERE name='Gorra Otaku Bordada'")
        db.execute("UPDATE products SET name='Cartas Pokémon TCG' WHERE name IN ('Sobre TCG Elemental','Sobre TCG')")
        db.execute("INSERT INTO settings(key,value) VALUES ('local_images_migrated','1')")
    catalog_migration = db.execute(
        "SELECT value FROM settings WHERE key='sample_catalog_images_v2'"
    ).fetchone()
    if not catalog_migration:
        catalog_updates = [
            ("Figura Ryuk Coleccionable", "/static/img/anime-figuras.jpg", "Figura Nezuko Coleccionable"),
            ("Figura Pokémon: Ash y starters", "/static/img/pokemon-figuras.jpg", "Figura Gojo Satoru"),
            ("Peluche Piplup", "/static/img/peluche-pikachu.jpg", "Peluche Totoro Grande"),
            ("Peluche Grotle", "/static/img/peluche-grotle.jpg", "Peluche Kawaii Chibi"),
            ("Camiseta Otaku", "/static/img/camiseta-otaku.jpg", "Gorra Otaku Bordada"),
            ("Cartas Pokémon TCG", "/static/img/cartas-pokemon.jpg", "Sobre TCG Elemental"),
            ("Cartas Pokémon TCG", "/static/img/cartas-pokemon.jpg", "Sobre TCG"),
            ("Caja TCG Legendario", "/static/img/cartas-pokemon.jpg", "Caja TCG Legendario"),
        ]
        for name, image_url, previous_name in catalog_updates:
            db.execute("UPDATE products SET name=?,image_url=? WHERE name=?",
                       (name, image_url, previous_name))
        db.execute("INSERT INTO settings(key,value) VALUES ('sample_catalog_images_v2','1')")
    catalog_details_migration = db.execute(
        "SELECT value FROM settings WHERE key='sample_catalog_details_v3'"
    ).fetchone()
    if not catalog_details_migration:
        catalog_descriptions = [
            ("Figura Ryuk Coleccionable", "Figura coleccionable de anime con caja de exhibición."),
            ("Figura Pokémon: Ash y starters", "Set de figuras coleccionables inspirado en aventuras Pokémon."),
            ("Peluche Piplup", "Peluche Pokémon suave de colección."),
            ("Peluche Grotle", "Peluche Pokémon para completar tu colección."),
            ("Llavero Anime Premium", "Llavero de peluche con personajes de anime."),
            ("Camiseta Otaku", "Camiseta básica para combinar con tu estilo."),
            ("Cartas Pokémon TCG", "Cartas coleccionables Pokémon para fans del TCG."),
        ]
        for name, description in catalog_descriptions:
            db.execute("UPDATE products SET description=? WHERE name=?", (description, name))
        db.execute("INSERT INTO settings(key,value) VALUES ('sample_catalog_details_v3','1')")
    extra_products = [
        ("Camiseta Anime Oversize", "Camiseta de algodón estilo streetwear para fans.", "Accesorios", 22.00, 12, "/static/img/camiseta-otaku.jpg"),
        ("Figura Pokémon Coleccionable", "Set de figuras de colección inspirado en aventuras Pokémon.", "Figuras", 29.00, 7, "/static/img/pokemon-figuras.jpg"),
        ("Llavero Plush Anime", "Llavero de peluche suave con personajes kawaii.", "Accesorios", 7.50, 14, "/static/img/llaveros-anime.jpg"),
    ]
    categories = {row["name"]: row["id"] for row in db.execute("SELECT * FROM categories").fetchall()}
    for name, description, category, price, stock, image_url in extra_products:
        db.execute(
            """INSERT INTO products(name,description,category_id,price,stock,image_url)
               SELECT ?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM products WHERE name=?)""",
            (name, description, categories[category], price, stock, image_url, name),
        )
    db.execute("UPDATE products SET compare_price=ROUND(price*1.2,2) WHERE compare_price<=price")
    db.commit()

@app.before_request
def ensure_db():
    init_db()

@app.context_processor
def common_values():
    db = get_db()
    settings = {row["key"]: row["value"] for row in db.execute("SELECT key,value FROM settings").fetchall()}
    return {
        "cart_count": sum(session.get("cart", {}).values()),
        "favorite_count": len(session.get("favorites", [])),
        "store_name": settings.get("store_name", "OtakuStore"),
        "social_handle": settings.get("social_handle", "@otakustore"),
    }

@app.route("/")
def index():
    db = get_db()
    categories = db.execute("""SELECT * FROM categories
                               ORDER BY CASE name WHEN 'Figuras' THEN 1 WHEN 'Manga' THEN 2
                               WHEN 'Peluches' THEN 3 WHEN 'Accesorios' THEN 4 WHEN 'TCG' THEN 5 ELSE 6 END""").fetchall()
    products = db.execute("""SELECT p.*, c.name AS category_name FROM products p
                             LEFT JOIN categories c ON c.id=p.category_id
                             WHERE p.active=1 ORDER BY p.id DESC LIMIT 8""").fetchall()
    return render_template("index.html", products=products, categories=categories)

@app.route("/catalog")
def catalog():
    db = get_db()
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    min_price = request.args.get("min_price", "0").strip()
    max_price = request.args.get("max_price", "60").strip()
    if not min_price.isdigit():
        min_price = "0"
    if not max_price.isdigit():
        max_price = "60"
    sql = """SELECT p.*, c.name AS category_name FROM products p
             LEFT JOIN categories c ON c.id=p.category_id WHERE p.active=1"""
    args = []
    if q:
        sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    if category.isdigit():
        sql += " AND p.category_id=?"
        args.append(int(category))
    sql += " AND p.price>=? AND p.price<=?"
    args.extend([int(min_price), int(max_price)])
    sql += " ORDER BY p.id DESC"
    products = db.execute(sql, args).fetchall()
    categories = db.execute("""SELECT * FROM categories
                               ORDER BY CASE name WHEN 'Figuras' THEN 1 WHEN 'Manga' THEN 2
                               WHEN 'Peluches' THEN 3 WHEN 'Accesorios' THEN 4 WHEN 'TCG' THEN 5 ELSE 6 END""").fetchall()
    return render_template("catalog.html", products=products, categories=categories, q=q,
                           selected_category=category, min_price=min_price, max_price=max_price)

@app.route("/product/<int:product_id>")
def product_detail(product_id):
    db = get_db()
    product = db.execute("""SELECT p.*, c.name AS category_name FROM products p
                            LEFT JOIN categories c ON c.id=p.category_id
                            WHERE p.id=? AND p.active=1""", (product_id,)).fetchone()
    if not product:
        abort(404)
    related = db.execute("""SELECT p.*, c.name AS category_name FROM products p
                            LEFT JOIN categories c ON c.id=p.category_id
                            WHERE p.active=1 AND p.category_id=? AND p.id!=?
                            LIMIT 4""", (product["category_id"], product_id)).fetchall()
    gallery_images = [product["image_url"]]
    return render_template("product.html", product=product, related=related, gallery_images=gallery_images)

@app.post("/favorite/<int:product_id>")
def toggle_favorite(product_id):
    db = get_db()
    product = db.execute("SELECT id FROM products WHERE id=? AND active=1", (product_id,)).fetchone()
    if not product:
        abort(404)
    favorites = set(session.get("favorites", []))
    if product_id in favorites:
        favorites.remove(product_id)
        flash("Producto eliminado de favoritos.", "success")
    else:
        favorites.add(product_id)
        flash("Producto agregado a favoritos.", "success")
    session["favorites"] = list(favorites)
    return redirect(request.referrer or url_for("favorites"))

@app.route("/favorites")
def favorites():
    db = get_db()
    favorites = session.get("favorites", [])
    products = []
    if favorites:
        placeholders = ",".join("?" for _ in favorites)
        products = db.execute(f"""SELECT p.*, c.name AS category_name FROM products p
                                  LEFT JOIN categories c ON c.id=p.category_id
                                  WHERE p.active=1 AND p.id IN ({placeholders})""",
                              tuple(favorites)).fetchall()
    return render_template("favorites.html", products=products)

@app.post("/cart/add/<int:product_id>")
def add_to_cart(product_id):
    product = get_db().execute("SELECT id, stock, active FROM products WHERE id=?", (product_id,)).fetchone()
    if not product or not product["active"]:
        abort(404)
    cart = session.get("cart", {})
    key = str(product_id)
    try:
        quantity = max(1, int(request.form.get("quantity", "1")))
    except ValueError:
        flash("La cantidad solicitada no es válida.", "error")
        return redirect(request.referrer or url_for("product_detail", product_id=product_id))
    if int(cart.get(key, 0)) + quantity <= product["stock"]:
        cart[key] = int(cart.get(key, 0)) + quantity
        session["cart"] = cart
        flash("Producto agregado al carrito.", "success")
    else:
        flash("No hay más unidades disponibles.", "error")
    return redirect(request.referrer or url_for("index"))

@app.route("/cart")
def cart():
    db = get_db()
    cart_data = session.get("cart", {})
    items, total = [], 0
    for pid, qty in cart_data.items():
        p = db.execute("""SELECT p.*, c.name AS category_name FROM products p
                          LEFT JOIN categories c ON c.id=p.category_id
                          WHERE p.id=? AND p.active=1""", (int(pid),)).fetchone()
        if p:
            subtotal = p["price"] * int(qty)
            items.append({"product": p, "quantity": int(qty), "subtotal": subtotal})
            total += subtotal
    return render_template("cart.html", items=items, total=total)

@app.post("/cart/update")
def update_cart():
    db = get_db()
    cart = session.get("cart", {})
    for pid in list(cart.keys()):
        raw = request.form.get(f"qty_{pid}", "0")
        try: qty = max(0, int(raw))
        except ValueError: qty = 0
        p = db.execute("SELECT stock FROM products WHERE id=?", (int(pid),)).fetchone()
        if qty == 0 or not p:
            cart.pop(pid, None)
        else:
            cart[pid] = min(qty, p["stock"])
    session["cart"] = cart
    flash("Carrito actualizado.", "success")
    return redirect(url_for("cart"))

@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    db = get_db()
    cart_data = session.get("cart", {})
    if not cart_data:
        flash("Tu carrito está vacío.", "error")
        return redirect(url_for("index"))
    items, total = [], 0
    for pid, qty in cart_data.items():
        p = db.execute("SELECT * FROM products WHERE id=? AND active=1", (int(pid),)).fetchone()
        if p:
            subtotal = p["price"] * int(qty)
            items.append({"product": p, "quantity": int(qty), "subtotal": subtotal})
            total += subtotal
    if not items:
        session["cart"] = {}
        flash("Los productos de tu carrito ya no están disponibles.", "error")
        return redirect(url_for("cart"))
    form_data = session.get("checkout_data", {})
    step = 2 if form_data else 1
    if request.method == "POST":
        action = request.form.get("action", "review")
        if action == "review":
            form_data = {
                "name": request.form.get("name", "").strip(),
                "email": request.form.get("email", "").strip().lower(),
                "phone": request.form.get("phone", "").strip(),
                "country": request.form.get("country", "").strip(),
                "address": request.form.get("address", "").strip(),
                "notes": request.form.get("notes", "").strip(),
            }
            if not all(form_data[key] for key in ("name", "email", "country", "address")):
                flash("Completa nombre, correo, país y dirección antes de revisar el pedido.", "error")
                return render_template("checkout.html", items=items, total=total,
                                       shipping=0 if total >= 50 else 5, form_data=form_data, step=1)
            session["checkout_data"] = form_data
            return render_template("checkout.html", items=items, total=total,
                                   shipping=0 if total >= 50 else 5, form_data=form_data, step=2)
        if action == "back":
            session.pop("checkout_data", None)
            return render_template("checkout.html", items=items, total=total,
                                   shipping=0 if total >= 50 else 5, form_data=form_data, step=1)
        if action != "confirm" or not form_data:
            abort(400)
        name = form_data["name"]
        email = form_data["email"]
        phone = form_data["phone"]
        country = form_data["country"]
        address = form_data["address"]
        notes = form_data["notes"]
        shipping = 0 if total >= 50 else 5
        for item in items:
            current = db.execute("SELECT stock FROM products WHERE id=?", (item["product"]["id"],)).fetchone()
            if not current or current["stock"] < item["quantity"]:
                flash(f"Inventario insuficiente para {item['product']['name']}.", "error")
                return redirect(url_for("cart"))
        session_customer_id = session.get("customer_id")
        authenticated_customer = None
        if session_customer_id:
            authenticated_customer = db.execute(
                "SELECT id FROM customers WHERE id=? AND password_hash!=''",
                (session_customer_id,),
            ).fetchone()
        if authenticated_customer:
            customer_id = authenticated_customer["id"]
            db.execute("UPDATE customers SET name=?,phone=?,address=?,country=? WHERE id=?",
                       (name, phone, address, country, customer_id))
        else:
            cur = db.execute("INSERT INTO customers(name,email,phone,address,country) VALUES (?,?,?,?,?)",
                             (name, email, phone, address, country))
            customer_id = cur.lastrowid
            session.pop("customer_id", None)
        order_total = total + shipping
        cur = db.execute(
            "INSERT INTO orders(customer_id,total,shipping,country,address,notes) VALUES (?,?,?,?,?,?)",
            (customer_id, order_total, shipping, country, address, notes),
        )
        order_id = cur.lastrowid
        for item in items:
            p = item["product"]
            db.execute("INSERT INTO order_items(order_id,product_id,quantity,unit_price) VALUES (?,?,?,?)",
                       (order_id,p["id"],item["quantity"],p["price"]))
            db.execute("UPDATE products SET stock=stock-? WHERE id=?", (item["quantity"],p["id"]))
        db.commit()
        session["cart"] = {}
        if authenticated_customer:
            session["customer_id"] = customer_id
        else:
            guest_order_ids = session.get("guest_order_ids", [])
            if not isinstance(guest_order_ids, list):
                guest_order_ids = []
            guest_order_ids.append(order_id)
            session["guest_order_ids"] = guest_order_ids[-50:]
        session.pop("checkout_data", None)
        order_ref = f"OS-{datetime.now().year}-{order_id:06d}"
        return render_template("success.html", order_id=order_id, order_ref=order_ref,
                               total=order_total, subtotal=total, shipping=shipping)
    if form_data:
        return render_template("checkout.html", items=items, total=total,
                               shipping=0 if total >= 50 else 5, form_data=form_data, step=2)
    return render_template("checkout.html", items=items, total=total,
                           shipping=0 if total >= 50 else 5, form_data={}, step=1)

@app.route("/account", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def account():
    db = get_db()
    customer_id = session.get("customer_id")
    if customer_id:
        authenticated_customer = db.execute(
            "SELECT email_verified FROM customers WHERE id=?", (customer_id,)
        ).fetchone()
        if not authenticated_customer or not authenticated_customer["email_verified"]:
            session.pop("customer_id", None)
            customer_id = None
            flash("Verifica tu correo electrónico para acceder a tu cuenta.", "error")
    if request.method == "POST":
        action = request.form.get("action", "login")
        if action == "logout":
            session.pop("customer_id", None)
            session.pop("_csrf_token", None)
            flash("Sesión cerrada.", "success")
            return redirect(url_for("account"))
        if action == "address" and customer_id:
            label = request.form.get("label", "Casa").strip() or "Casa"
            country = request.form.get("country", "").strip()
            address = request.form.get("address", "").strip()
            if not country or not address:
                flash("Completa país y dirección.", "error")
            else:
                db.execute("INSERT INTO customer_addresses(customer_id,label,country,address) VALUES (?,?,?,?)",
                           (customer_id, label, country, address))
                db.commit()
                flash("Dirección guardada.", "success")
            return redirect(url_for("account") + "#addresses")
        if action == "delete_address" and customer_id:
            address_id = request.form.get("address_id", "")
            if not address_id.isdigit():
                abort(400)
            db.execute("DELETE FROM customer_addresses WHERE id=? AND customer_id=?",
                       (int(address_id), customer_id))
            db.commit()
            return redirect(url_for("account") + "#addresses")
        if action == "password" and customer_id:
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            customer = db.execute("SELECT password_hash FROM customers WHERE id=?", (customer_id,)).fetchone()
            current_password = request.form.get("current_password", "")
            if customer["password_hash"] and not check_password_hash(customer["password_hash"], current_password):
                flash("La contraseña actual no es correcta.", "error")
            elif len(new_password) < 8:
                flash("La nueva contraseña debe tener al menos 8 caracteres.", "error")
            elif new_password != confirm_password:
                flash("Las contraseñas nuevas no coinciden.", "error")
            else:
                db.execute("UPDATE customers SET password_hash=? WHERE id=?",
                           (generate_password_hash(new_password), customer_id))
                db.commit()
                flash("Contraseña actualizada.", "success")
            return redirect(url_for("account") + "#password")
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        if not is_valid_email(email):
            flash("Indica un correo electrónico válido.", "error")
            return redirect(url_for("account"))
        if action == "update" and session.get("customer_id"):
            conflict = db.execute(
                "SELECT id FROM customers WHERE email=? AND id!=? AND password_hash!='' LIMIT 1",
                (email, session["customer_id"]),
            ).fetchone()
            if conflict:
                flash("Ese correo ya está asociado a otra cuenta.", "error")
                return redirect(url_for("account") + "#profile")
            country = request.form.get("country", "").strip()
            address = request.form.get("address", "").strip()
            current_email = db.execute(
                "SELECT email FROM customers WHERE id=?", (session["customer_id"],)
            ).fetchone()["email"]
            email_changed = email != current_email
            if email_changed:
                updated_id = session["customer_id"]
                db.execute(
                    """UPDATE customers SET name=?,email=?,phone=?,country=?,address=?,
                       email_verified=0 WHERE id=?""",
                    (name or "Cliente Otaku", email, phone, country, address, updated_id),
                )
                db.commit()
                session.pop("customer_id", None)
                session.pop("_csrf_token", None)
                issue_verification_email(email, updated_id)
                flash("Confirma el nuevo correo desde el enlace que te enviamos.", "success")
                return redirect(url_for("account"))
            db.execute(
                """UPDATE customers SET name=?,email=?,phone=?,country=?,address=?
                   WHERE id=?""",
                (name or "Cliente Otaku", email, phone, country, address, session["customer_id"]),
            )
            db.commit()
            flash("Información actualizada.", "success")
            return redirect(url_for("account") + "#profile")
        customer = db.execute(
            "SELECT * FROM customers WHERE email=? AND password_hash!='' ORDER BY id DESC LIMIT 1",
            (email,),
        ).fetchone()
        password = request.form.get("password", "")
        if not customer:
            if not name or len(password) < 8:
                flash("Para crear una cuenta indica tu nombre y una contraseña de 8 caracteres.", "error")
                return redirect(url_for("account"))
            cur = db.execute("INSERT INTO customers(name,email,phone,password_hash) VALUES (?,?,?,?)",
                             (name, email, phone, generate_password_hash(password)))
            customer = db.execute("SELECT * FROM customers WHERE id=?", (cur.lastrowid,)).fetchone()
            db.commit()
            issue_verification_email(email, customer["id"])
            flash("Cuenta creada. Verifica tu correo antes de iniciar sesión.", "success")
            return redirect(url_for("account"))
        else:
            if not check_password_hash(customer["password_hash"], password):
                flash("Correo o contraseña incorrectos.", "error")
                return redirect(url_for("account"))
            if not customer["email_verified"]:
                issue_verification_email(email, customer["id"])
                flash("Tu cuenta aún no está verificada. Te enviamos un nuevo enlace.", "error")
                return redirect(url_for("account"))
        db.commit()
        session.pop("_csrf_token", None)
        session["customer_id"] = customer["id"]
        flash("Has iniciado sesión.", "success")
        return redirect(url_for("account"))

    customer = None
    orders, addresses = [], []
    if session.get("customer_id"):
        customer = db.execute("SELECT * FROM customers WHERE id=?", (session["customer_id"],)).fetchone()
        if customer:
            orders = db.execute("SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC",
                                (customer["id"],)).fetchall()
            addresses = db.execute("SELECT * FROM customer_addresses WHERE customer_id=? ORDER BY id DESC",
                                   (customer["id"],)).fetchall()
    favorite_products = []
    favorites = session.get("favorites", [])
    if customer and favorites:
        placeholders = ",".join("?" for _ in favorites)
        favorite_products = db.execute(
            f"SELECT id,name,price,image_url FROM products WHERE active=1 AND id IN ({placeholders})",
            tuple(favorites),
        ).fetchall()
    return render_template("account.html", customer=customer, orders=orders,
                           addresses=addresses, favorite_products=favorite_products)


@app.route("/account/verify/<token>", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def verify_account(token):
    try:
        payload = email_verification_serializer.loads(
            token,
            salt="otakustore-email-verification",
            max_age=EMAIL_VERIFICATION_MAX_AGE,
        )
    except SignatureExpired:
        flash("El enlace de verificación venció. Inicia sesión para solicitar otro.", "error")
        return redirect(url_for("account"))
    except BadSignature:
        abort(400, description="El enlace de verificación no es válido.")
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("customer_id"), int)
        or not isinstance(payload.get("email"), str)
    ):
        abort(400, description="El enlace de verificación no es válido.")
    db = get_db()
    customer = db.execute(
        "SELECT id,email_verified FROM customers WHERE id=? AND email=? AND password_hash!=''",
        (payload["customer_id"], payload["email"]),
    ).fetchone()
    if not customer:
        abort(404)
    if request.method == "POST":
        db.execute("UPDATE customers SET email_verified=1 WHERE id=?", (customer["id"],))
        db.commit()
        session.pop("_csrf_token", None)
        session["customer_id"] = customer["id"]
        flash("Correo verificado. Ya puedes usar tu cuenta.", "success")
        return redirect(url_for("account"))
    return render_template("verify_account.html", email=payload["email"], token=token)


@app.route("/order/<int:order_id>/track")
def track_order(order_id):
    db = get_db()
    order = db.execute("""SELECT o.*, c.name customer_name, c.email
                          FROM orders o JOIN customers c ON c.id=o.customer_id
                          WHERE o.id=?""", (order_id,)).fetchone()
    if not order:
        abort(404)
    is_account_owner = session.get("customer_id") == order["customer_id"]
    guest_order_ids = session.get("guest_order_ids", [])
    if not isinstance(guest_order_ids, list):
        guest_order_ids = []
    is_guest_order = order_id in guest_order_ids
    if not is_account_owner and not is_guest_order:
        abort(403)
    items = db.execute("""SELECT oi.*, p.name, p.image_url
                          FROM order_items oi JOIN products p ON p.id=oi.product_id
                          WHERE oi.order_id=?""", (order_id,)).fetchall()
    statuses = ["Pedido recibido", "Pago confirmado", "En preparación", "Enviado", "Entregado"]
    status_progress = {"Recibido": 0, "En preparación": 2, "Enviado": 3, "Entregado": 4}
    current_status = status_progress.get(order["status"], -1)
    order_ref = f"OS-{order['created_at'][:4]}-{order_id:06d}"
    return render_template("tracking.html", order=order, items=items,
                           statuses=statuses, current_status=current_status, order_ref=order_ref)

@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def admin_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if hmac.compare_digest(email.encode("utf-8"), ADMIN_EMAIL.encode("utf-8")) and hmac.compare_digest(
            password.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")
        ):
            session.pop("_csrf_token", None)
            session["admin"] = True
            return redirect(url_for("admin_dashboard"))
        flash("El correo o la contraseña no son correctos.", "error")
    return render_template("admin_login.html")

@app.post("/admin/logout")
def admin_logout():
    session.pop("admin", None)
    session.pop("_csrf_token", None)
    return redirect(url_for("index"))

def require_admin():
    if not session.get("admin"):
        return redirect(url_for("admin_login"))
    return None

@app.route("/admin")
def admin():
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/dashboard")
def admin_dashboard():
    check = require_admin()
    if check: return check
    db = get_db()
    sales = db.execute("SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='Cancelado'").fetchone()[0]
    order_count = db.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
    product_count = db.execute("SELECT COUNT(*) FROM products").fetchone()[0]
    customer_count = db.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    recent_orders = db.execute("""SELECT o.*, cu.name customer_name
                                  FROM orders o JOIN customers cu ON cu.id=o.customer_id
                                  ORDER BY o.id DESC LIMIT 5""").fetchall()
    settings = {row["key"]: row["value"] for row in db.execute("SELECT key,value FROM settings").fetchall()}
    return render_template("admin_dashboard.html", sales=sales, order_count=order_count,
                           product_count=product_count, customer_count=customer_count,
                           recent_orders=recent_orders, settings=settings)

@app.route("/admin/products")
def admin_products():
    check = require_admin()
    if check: return check
    db = get_db()
    q = request.args.get("q", "").strip()
    edit_id = request.args.get("edit", "").strip()
    sql = """SELECT p.*, c.name category_name FROM products p
             LEFT JOIN categories c ON c.id=p.category_id"""
    args = []
    if q:
        sql += " WHERE p.name LIKE ?"
        args.append(f"%{q}%")
    sql += " ORDER BY p.id DESC"
    products = db.execute(sql, args).fetchall()
    editing = db.execute("SELECT * FROM products WHERE id=?", (edit_id,)).fetchone() if edit_id.isdigit() else None
    categories = db.execute("SELECT * FROM categories ORDER BY name").fetchall()
    images = sorted(path.name for path in (BASE_DIR / "web" / "core" / "static" / "img").glob("*.jpg"))
    return render_template("admin_products.html", products=products, categories=categories, q=q,
                           editing=editing, images=images)

@app.route("/admin/orders")
def admin_orders():
    check = require_admin()
    if check: return check
    db = get_db()
    q = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "").strip()
    sql = """SELECT o.*, cu.name customer_name, cu.email FROM orders o
             JOIN customers cu ON cu.id=o.customer_id"""
    args = []
    if q:
        sql += " WHERE (cu.name LIKE ? OR cu.email LIKE ? OR o.id=?)"
        args.extend([f"%{q}%", f"%{q}%", int(q) if q.isdigit() else -1])
    if status_filter in ["Recibido", "En preparación", "Enviado", "Entregado", "Cancelado"]:
        sql += " AND " if " WHERE " in sql else " WHERE "
        sql += "o.status=?"
        args.append(status_filter)
    sql += " ORDER BY o.id DESC"
    orders = db.execute(sql, args).fetchall()
    status_counts = {row["status"]: row["count"] for row in db.execute(
        "SELECT status,COUNT(*) count FROM orders GROUP BY status"
    ).fetchall()}
    return render_template("admin_orders.html", orders=orders, q=q, status_filter=status_filter,
                           status_counts=status_counts,
                           statuses=["Recibido", "En preparación", "Enviado", "Entregado", "Cancelado"])

@app.route("/admin/customers")
def admin_customers():
    check = require_admin()
    if check: return check
    db = get_db()
    q = request.args.get("q", "").strip()
    sql = """SELECT c.*, COUNT(o.id) AS order_count,
                    COALESCE(SUM(CASE WHEN o.status!='Cancelado' THEN o.total ELSE 0 END),0) AS total_spent
             FROM customers c LEFT JOIN orders o ON o.customer_id=c.id"""
    args = []
    if q:
        sql += " WHERE c.name LIKE ? OR c.email LIKE ?"
        args.extend([f"%{q}%", f"%{q}%"])
    sql += " GROUP BY c.id ORDER BY c.id DESC"
    customers = db.execute(sql, args).fetchall()
    return render_template("admin_customers.html", customers=customers, q=q)

@app.route("/admin/customer/<int:customer_id>")
def admin_customer_detail(customer_id):
    check = require_admin()
    if check: return check
    db = get_db()
    customer = db.execute(
        "SELECT id,name,email,phone,address,country FROM customers WHERE id=?",
        (customer_id,),
    ).fetchone()
    if not customer:
        abort(404)
    orders = db.execute(
        "SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC",
        (customer_id,),
    ).fetchall()
    order_items = db.execute(
        """SELECT oi.order_id,oi.quantity,oi.unit_price,p.name,p.image_url
           FROM order_items oi
           JOIN orders o ON o.id=oi.order_id
           JOIN products p ON p.id=oi.product_id
           WHERE o.customer_id=?
           ORDER BY oi.order_id DESC,oi.id""",
        (customer_id,),
    ).fetchall()
    items_by_order = {}
    for item in order_items:
        items_by_order.setdefault(item["order_id"], []).append(item)
    order_details = [
        {"order": order, "items": items_by_order.get(order["id"], [])}
        for order in orders
    ]
    total_spent = db.execute(
        """SELECT COALESCE(SUM(total),0) FROM orders
           WHERE customer_id=? AND status!='Cancelado'""",
        (customer_id,),
    ).fetchone()[0]
    return render_template(
        "admin_customer_detail.html",
        customer=customer,
        order_details=order_details,
        total_spent=total_spent,
    )

@app.route("/admin/statistics")
def admin_statistics():
    check = require_admin()
    if check: return check
    db = get_db()
    category_sales = db.execute("""SELECT c.name, COUNT(oi.id) units, COALESCE(SUM(oi.unit_price*oi.quantity),0) revenue
                                   FROM categories c
                                   LEFT JOIN products p ON p.category_id=c.id
                                   LEFT JOIN order_items oi ON oi.product_id=p.id
                                   GROUP BY c.id,c.name ORDER BY revenue DESC""").fetchall()
    top_products = db.execute("""SELECT p.name, SUM(oi.quantity) units
                                 FROM order_items oi JOIN products p ON p.id=oi.product_id
                                 GROUP BY p.id,p.name ORDER BY units DESC LIMIT 8""").fetchall()
    return render_template("admin_statistics.html", category_sales=category_sales, top_products=top_products)

@app.route("/admin/settings", methods=["GET", "POST"])
def admin_settings():
    check = require_admin()
    if check: return check
    db = get_db()
    if request.method == "POST":
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('store_name',?)",
                   (request.form.get("store_name", "").strip() or "OtakuStore",))
        db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('social_handle',?)",
                   (request.form.get("social_handle", "").strip() or "@otakustore",))
        db.commit()
        flash("Configuración guardada.", "success")
        return redirect(url_for("admin_settings"))
    settings = {row["key"]: row["value"] for row in db.execute("SELECT key,value FROM settings").fetchall()}
    return render_template("admin_settings.html", settings=settings)

@app.route("/admin/product", methods=["POST"])
def save_product():
    check = require_admin()
    if check: return check
    db = get_db()
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    category_id = request.form.get("category_id", "")
    image_url = request.form.get("image_url", "").strip()
    try:
        price = float(request.form.get("price", "0"))
        compare_price = float(request.form.get("compare_price", "0") or 0)
        stock = int(request.form.get("stock", "0"))
        cid = int(category_id)
        if not name or not math.isfinite(price) or not math.isfinite(compare_price) or price < 0 or compare_price < 0 or stock < 0:
            raise ValueError()
    except (ValueError, TypeError):
        flash("Verifica nombre, categoría, precio y existencias.", "error")
        return redirect(url_for("admin_products"))
    if not db.execute("SELECT id FROM categories WHERE id=?", (cid,)).fetchone():
        flash("La categoría seleccionada no existe.", "error")
        return redirect(url_for("admin_products"))
    image_name = Path(image_url).name if image_url.startswith("/static/img/") else ""
    allowed_images = {path.name for path in (BASE_DIR / "web" / "core" / "static" / "img").glob("*.jpg")}
    if image_name not in allowed_images:
        flash("Selecciona una imagen local disponible.", "error")
        return redirect(url_for("admin_products"))
    pid = request.form.get("product_id", "").strip()
    if pid:
        if not pid.isdigit() or not db.execute("SELECT id FROM products WHERE id=?", (int(pid),)).fetchone():
            abort(404)
        db.execute("""UPDATE products SET name=?,description=?,category_id=?,price=?,compare_price=?,stock=?,image_url=?
                      WHERE id=?""",
                   (name, description, cid, price, compare_price, stock, f"/static/img/{image_name}", int(pid)))
    else:
        db.execute("""INSERT INTO products(name,description,category_id,price,compare_price,stock,image_url)
                      VALUES (?,?,?,?,?,?,?)""",
                   (name, description, cid, price, compare_price, stock, f"/static/img/{image_name}"))
    db.commit()
    flash("Producto guardado.", "success")
    return redirect(url_for("admin_products"))

@app.post("/admin/product/<int:product_id>/toggle")
def toggle_product(product_id):
    check = require_admin()
    if check: return check
    db = get_db()
    db.execute("UPDATE products SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (product_id,))
    db.commit()
    return redirect(request.referrer or url_for("admin_products"))

@app.post("/admin/order/<int:order_id>/status")
def update_order_status(order_id):
    check = require_admin()
    if check: return check
    status = request.form.get("status", "Recibido")
    if status not in ["Recibido","En preparación","Enviado","Entregado","Cancelado"]:
        abort(400)
    db = get_db()
    previous = db.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
    if not previous:
        abort(404)
    if previous["status"] != "Cancelado" and status == "Cancelado":
        items = db.execute("SELECT product_id,quantity FROM order_items WHERE order_id=?", (order_id,)).fetchall()
        for item in items:
            db.execute("UPDATE products SET stock=stock+? WHERE id=?", (item["quantity"], item["product_id"]))
    elif previous["status"] == "Cancelado" and status != "Cancelado":
        items = db.execute("SELECT product_id,quantity FROM order_items WHERE order_id=?", (order_id,)).fetchall()
        for item in items:
            product = db.execute("SELECT stock FROM products WHERE id=?", (item["product_id"],)).fetchone()
            if not product or product["stock"] < item["quantity"]:
                db.rollback()
                flash("No se puede reactivar el pedido: inventario insuficiente.", "error")
                return redirect(url_for("admin_orders"))
            db.execute("UPDATE products SET stock=stock-? WHERE id=?", (item["quantity"], item["product_id"]))
    db.execute("UPDATE orders SET status=? WHERE id=?", (status, order_id))
    db.commit()
    flash("Estado del pedido actualizado.", "success")
    return redirect(url_for("admin_orders"))

@app.route("/health")
def health():
    return {"status": "ok", "database": "sqlite"}

if __name__ == "__main__":
    if IS_PRODUCTION:
        raise RuntimeError("No uses el servidor integrado de Flask en producción.")
    with app.app_context():
        init_db()
    app.run(host="127.0.0.1", debug=False)
