"""GROUPE SABA SÉCURITÉ — application de suivi des sites, effectifs et visites de contrôle.

Version 3 (décembre 2026). La base SQLite reste compatible avec les versions précédentes :
toutes les migrations sont additives (aucune table ni colonne supprimée).
"""
import os, sqlite3, secrets, csv, io, json, re, unicodedata, zipfile, logging, time
from contextlib import contextmanager
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape
from decimal import Decimal, InvalidOperation
from datetime import datetime, date, timedelta
from functools import wraps
from flask import (Flask, request, session, redirect, url_for, flash, render_template,
                   Response, abort, jsonify, g)
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

APP_VERSION = '3.1 · 03/12/2026'

app = Flask(__name__)
logger = logging.getLogger('saba')
logging.basicConfig(level=logging.INFO)

app.secret_key = os.environ.get('SECRET_KEY', '')
if not app.secret_key:
    # Sans SECRET_KEY, chaque processus Gunicorn aurait sa propre clé : déconnexions aléatoires.
    logger.warning('SECRET_KEY absente : clé temporaire générée. Configurez SECRET_KEY en production.')
    app.secret_key = secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=int(os.environ.get('SESSION_HOURS', '12') or 12)),
    MAX_CONTENT_LENGTH=12 * 1024 * 1024,
)
DB = os.environ.get('DATABASE_PATH', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'saba.sqlite3'))
ROLES = {'admin': 'Administrateur', 'coordinateur': 'Coordinateur général', 'securite': 'Responsable sécurité',
         'dga': 'DGA', 'controleur': 'Contrôleur', 'lecture': 'Consultation'}
APPROVERS = ('coordinateur', 'securite', 'dga')
MANAGERS = ('admin', *APPROVERS)            # gestion des effectifs et des agents
SITE_EDITORS = ('admin', 'coordinateur', 'securite')
STATUSES = ('EN ATTENTE', 'VALIDÉE', 'REJETÉE')
VISITS_PER_PAGE = 100
LOGIN_WINDOW = 15 * 60                       # secondes
LOGIN_MAX_PER_USER = 5
LOGIN_MAX_PER_IP = 25
MONTHS = ['Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin', 'Juillet', 'Août',
          'Septembre', 'Octobre', 'Novembre', 'Décembre']
MONTHS_SHORT = ['Jan', 'Fév', 'Mar', 'Avr', 'Mai', 'Juin', 'Juil', 'Août', 'Sep', 'Oct', 'Nov', 'Déc']


# --------------------------------------------------------------------------- base de données

@contextmanager
def conn():
    """Connexion courte : validée si tout se passe bien, annulée sinon, puis toujours fermée."""
    c = sqlite3.connect(DB, timeout=20)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except BaseException:
        c.rollback()
        raise
    finally:
        c.close()


def one(query, args=()):
    with conn() as c:
        return c.execute(query, args).fetchone()


def many(query, args=()):
    with conn() as c:
        return c.execute(query, args).fetchall()


def now_iso():
    return datetime.now().isoformat(timespec='seconds')


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB)), exist_ok=True)
    with conn() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS zones(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, responsable TEXT DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, quartier TEXT DEFAULT '', responsable TEXT DEFAULT '', client TEXT DEFAULT '', situation TEXT DEFAULT 'ACTIF', observations TEXT DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id), visit_date TEXT NOT NULL, controleur TEXT NOT NULL, effected INTEGER NOT NULL DEFAULT 1, observations TEXT DEFAULT '', created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'EN ATTENTE', approved_by INTEGER REFERENCES users(id), approved_at TEXT, approval_note TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS visit_messages(id INTEGER PRIMARY KEY, visit_id INTEGER NOT NULL REFERENCES visits(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id), message TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS site_agents(id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites(id), matricule TEXT NOT NULL COLLATE NOCASE UNIQUE, full_name TEXT NOT NULL, contact TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS site_agents_site_idx ON site_agents(site_id);
        CREATE INDEX IF NOT EXISTS visit_messages_visit_idx ON visit_messages(visit_id);
        CREATE INDEX IF NOT EXISTS visits_date_idx ON visits(visit_date);
        CREATE INDEX IF NOT EXISTS visits_site_idx ON visits(site_id);
        CREATE INDEX IF NOT EXISTS visits_status_idx ON visits(status);
        CREATE INDEX IF NOT EXISTS visits_creator_idx ON visits(created_by);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, entity TEXT, entity_id INTEGER, created_at TEXT, details TEXT);
        CREATE INDEX IF NOT EXISTS audit_entity_idx ON audit(entity,entity_id);
        CREATE TABLE IF NOT EXISTS notifications(
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            actor_id INTEGER REFERENCES users(id),
            visit_id INTEGER NOT NULL REFERENCES visits(id) ON DELETE CASCADE,
            event_type TEXT NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            read_at TEXT
        );
        CREATE INDEX IF NOT EXISTS notifications_user_unread_idx ON notifications(user_id,read_at,id);
        CREATE INDEX IF NOT EXISTS notifications_visit_idx ON notifications(visit_id);
        CREATE TABLE IF NOT EXISTS login_failures(id INTEGER PRIMARY KEY, key TEXT NOT NULL, created_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS login_failures_key_idx ON login_failures(key,created_at);
        ''')
        existing = {r['name'] for r in c.execute('PRAGMA table_info(sites)')}
        if 'zone_id' not in existing:
            c.execute('ALTER TABLE sites ADD COLUMN zone_id INTEGER REFERENCES zones(id)')
        for col, definition in (('agent_count', 'INTEGER'), ('agent_count_updated_at', 'TEXT'),
                                ('agent_count_updated_by', 'INTEGER'), ('archived_at', 'TEXT'),
                                ('archived_by', 'INTEGER'), ('archive_reason', 'TEXT')):
            if col not in existing:
                c.execute(f'ALTER TABLE sites ADD COLUMN {col} {definition}')
        zone_columns = {r['name'] for r in c.execute('PRAGMA table_info(zones)')}
        if 'responsable_user_id' not in zone_columns:
            c.execute('ALTER TABLE zones ADD COLUMN responsable_user_id INTEGER REFERENCES users(id)')
        c.executescript('''
        CREATE TABLE IF NOT EXISTS relances(
            id INTEGER PRIMARY KEY,
            zone_id INTEGER REFERENCES zones(id),
            period_type TEXT NOT NULL,
            period_label TEXT NOT NULL,
            period_start TEXT NOT NULL,
            period_end TEXT NOT NULL,
            site_ids TEXT NOT NULL,
            site_list TEXT NOT NULL,
            message TEXT DEFAULT '',
            sent_by INTEGER NOT NULL REFERENCES users(id),
            sent_to INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            read_at TEXT,
            done_at TEXT,
            done_note TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS relances_to_idx ON relances(sent_to,read_at);
        CREATE INDEX IF NOT EXISTS relances_zone_idx ON relances(zone_id,created_at);
        ''')
        user_columns = {r['name'] for r in c.execute('PRAGMA table_info(users)')}
        for col, definition in (('must_change_password', 'INTEGER NOT NULL DEFAULT 0'),
                                ('password_changed_at', 'TEXT'),
                                ('auth_version', 'INTEGER NOT NULL DEFAULT 0'),
                                ('last_login_at', 'TEXT')):
            if col not in user_columns:
                c.execute(f'ALTER TABLE users ADD COLUMN {col} {definition}')


def log(c, action, entity, entity_id, details=''):
    c.execute('INSERT INTO audit(user_id,action,entity,entity_id,created_at,details) VALUES(?,?,?,?,?,?)',
              (session.get('uid'), action, entity, entity_id, now_iso(), details))


def notify(c, visit_id, event_type, title, message, creator_id=None, include_responsables=True):
    """Notifications dans la même transaction que l'événement d'origine."""
    actor_id = session.get('uid')
    recipients = set()
    if creator_id is not None:
        recipients.add(creator_id)
    if include_responsables:
        recipients.update(r['id'] for r in c.execute(
            "SELECT id FROM users WHERE active=1 AND role IN ('admin','coordinateur','securite','dga')"))
    recipients.discard(actor_id)
    if not recipients:
        return
    ph = ','.join('?' for _ in recipients)
    active = [r['id'] for r in c.execute(f'SELECT id FROM users WHERE active=1 AND id IN ({ph})', list(recipients))]
    stamp = now_iso()
    c.executemany('''INSERT INTO notifications(user_id,actor_id,visit_id,event_type,title,message,created_at)
                     VALUES(?,?,?,?,?,?,?)''',
                  [(rid, actor_id, visit_id, event_type, title, message, stamp) for rid in active])


def unread_notifications(uid):
    return one('''SELECT (SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at IS NULL)
                       + (SELECT COUNT(*) FROM relances WHERE sent_to=? AND read_at IS NULL) AS n''', (uid, uid))['n']


def all_zones():
    return many('SELECT id,name FROM zones ORDER BY name')


def selected_zone(value):
    if not value:
        return None
    if not str(value).isdigit() or not one('SELECT id FROM zones WHERE id=?', (value,)):
        abort(400, 'Zone invalide.')
    return int(value)


# --------------------------------------------------------------------------- authentification

def current():
    """Utilisateur connecté (mis en cache pour la durée de la requête)."""
    uid = session.get('uid')
    if not uid:
        return None
    if 'me' not in g:
        user = one('SELECT id,username,role,must_change_password,auth_version FROM users WHERE id=? AND active=1', (uid,))
        # Une réinitialisation, une désactivation ou un changement de mot de passe ferme les autres sessions.
        if user and (user['auth_version'] or 0) != session.get('av', 0):
            user = None
        if user is None:
            session.clear()
        g.me = user
    return g.me


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current():
            return redirect(url_for('login', next=request.full_path if request.method == 'GET' else None))
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorate(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current()['role'] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorate


def token():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(24)
    return session['csrf']


def client_ip():
    return (request.access_route[0] if request.access_route else request.remote_addr) or 'inconnu'


def too_many_failures(keys_limits):
    cutoff = time.time() - LOGIN_WINDOW
    with conn() as c:
        c.execute('DELETE FROM login_failures WHERE created_at<?', (cutoff,))
        for key, limit in keys_limits:
            n = c.execute('SELECT COUNT(*) FROM login_failures WHERE key=? AND created_at>=?', (key, cutoff)).fetchone()[0]
            if n >= limit:
                return True
    return False


def record_failure(*keys):
    with conn() as c:
        c.executemany('INSERT INTO login_failures(key,created_at) VALUES(?,?)', [(k, time.time()) for k in keys])


def safe_next(target):
    """N'autorise qu'une redirection interne après connexion."""
    if target and target.startswith('/') and not target.startswith('//') and '\\' not in target:
        return target
    return None


@app.before_request
def check_csrf():
    if request.method == 'POST' and not secrets.compare_digest(request.form.get('csrf', ''), token()):
        abort(400, 'Jeton de sécurité expiré ou invalide. Actualisez la page puis recommencez.')


@app.before_request
def require_new_password():
    if request.endpoint in ('static', 'password', 'logout', 'login', 'setup', 'forgot_password',
                            'admin_emergency_recovery', 'health'):
        return None
    if session.get('uid'):
        user = current()
        if user and user['must_change_password']:
            return redirect(url_for('password'))


@app.after_request
def security_headers(resp):
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'DENY')
    resp.headers.setdefault('Referrer-Policy', 'same-origin')
    resp.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    resp.headers.setdefault('Content-Security-Policy',
                            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                            "script-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
    if app.config['SESSION_COOKIE_SECURE']:
        resp.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
    # Pages contenant des données internes : pas de cache sur les postes partagés.
    if session.get('uid') and resp.mimetype == 'text/html':
        resp.headers.setdefault('Cache-Control', 'no-store, private')
    return resp


ERROR_TEXTS = {400: 'Requête invalide.', 403: "Vous n'avez pas les droits nécessaires pour cette action.",
               404: 'Page ou élément introuvable.', 405: 'Méthode non autorisée.',
               409: "Cette opération n'est plus possible dans l'état actuel.",
               413: 'Fichier trop volumineux (12 Mo maximum).', 500: 'Erreur interne. Réessayez dans un instant.'}


@app.errorhandler(HTTPException)
def http_error(e):
    code = e.code or 500
    default = type(e).description
    message = e.description if e.description and e.description != default else ERROR_TEXTS.get(code, default)
    if request.path.startswith('/notifications/count'):
        return jsonify({'error': message}), code
    return render_template('error.html', code=code, message=message), code


@app.errorhandler(Exception)
def server_error(e):
    logger.exception('Erreur non gérée')
    return render_template('error.html', code=500, message=ERROR_TEXTS[500]), 500


@app.template_filter('dt')
def format_dt(value):
    """2026-12-02 → 02/12/2026 ; 2026-12-02T10:15:00 → 02/12/2026 10:15."""
    if not value:
        return '—'
    s = str(value)
    m = re.match(r'(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}))?', s)
    if not m:
        return s
    y, mo, d, h, mi = m.groups()
    return f'{d}/{mo}/{y}' + (f' {h}:{mi}' if h else '')


@app.context_processor
def context():
    me = current()
    pending = 0
    if me and me['role'] in APPROVERS:
        pending = one("SELECT COUNT(*) n FROM visits WHERE status='EN ATTENTE'")['n']
    return {'me': me, 'csrf_token': token, 'roles': ROLES, 'today': date.today().isoformat(),
            'unread_count': unread_notifications(me['id']) if me else 0, 'pending_count': pending,
            'approvers': APPROVERS, 'open_relances': open_relances(me['id']) if me else 0, 'managers': MANAGERS, 'site_editors': SITE_EDITORS,
            'app_version': APP_VERSION}


def page_args(total, per_page):
    pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(pages, request.args.get('page', 1, type=int) or 1))
    return page, pages


def page_url(page):
    args = request.args.to_dict()
    args['page'] = page
    return url_for(request.endpoint, **{**(request.view_args or {}), **args})


app.jinja_env.globals['page_url'] = page_url


# Icônes SVG intégrées (aucun service externe) : {{ icon('nom') }} dans les pages.
ICONS = {
    'dashboard': '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    'map': '<path d="M3 6l6-3 6 3 6-3v15l-6 3-6-3-6 3z"/><path d="M9 3v15M15 6v15"/>',
    'building': '<rect x="4" y="2" width="16" height="20" rx="2"/><path d="M9 22v-4h6v4M8 6h.01M12 6h.01M16 6h.01M8 10h.01M12 10h.01M16 10h.01M8 14h.01M12 14h.01M16 14h.01"/>',
    'clipboard': '<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="M9 14l2 2 4-4"/>',
    'chart': '<path d="M3 3v18h18"/><path d="M8 17v-5M13 17V8M18 17v-9"/>',
    'bell': '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    'shield': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
    'user': '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"/>',
    'users': '<circle cx="9" cy="8" r="4"/><path d="M2 21v-1a6 6 0 0 1 6-6h2a6 6 0 0 1 6 6v1M16 3.5a4 4 0 0 1 0 8M22 21v-1a5 5 0 0 0-3.5-4.8"/>',
    'key': '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M16 7l3 3M18.5 4.5l2 2"/>',
    'logout': '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    'upload': '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
    'download': '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
    'list': '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    'check': '<circle cx="12" cy="12" r="10"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    'clock': '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    'target': '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
    'chevron': '<path d="M6 9l6 6 6-6"/>',
    'menu': '<path d="M3 6h18M3 12h18M3 18h18"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'printer': '<path d="M6 9V2h12v7"/><rect x="6" y="14" width="12" height="8"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/>',
    'alert': '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    'archive': '<rect x="2" y="4" width="20" height="5" rx="1"/><path d="M4 9v10a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9M10 13h4"/>',
    'database': '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/>',
    'arrow-left': '<path d="M19 12H5M12 19l-7-7 7-7"/>',
    'arrow-right': '<path d="M5 12h14M12 5l7 7-7 7"/>',
    'send': '<path d="M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z"/>',
    'calendar': '<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
    'x': '<circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/>',
}


def icon(name, cls=''):
    from markupsafe import Markup
    return Markup(f'<svg class="ico {cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
                  f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS.get(name, "")}</svg>')


app.jinja_env.globals['icon'] = icon


# --------------------------------------------------------------------------- notifications

@app.route('/notifications')
@login_required
def notifications_page():
    rows = many('''SELECT n.*,u.username actor_name,s.code,s.name site_name
                   FROM notifications n
                   LEFT JOIN users u ON u.id=n.actor_id
                   JOIN visits v ON v.id=n.visit_id
                   JOIN sites s ON s.id=v.site_id
                   WHERE n.user_id=? ORDER BY n.id DESC LIMIT 100''', (current()['id'],))
    return render_template('notifications.html', notifications=rows)


@app.route('/notifications/count')
@login_required
def notifications_count():
    response = jsonify({'unread': unread_notifications(current()['id'])})
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.post('/notifications/<int:nid>/read')
@login_required
def notification_read(nid):
    with conn() as c:
        row = c.execute('SELECT visit_id FROM notifications WHERE id=? AND user_id=?', (nid, current()['id'])).fetchone()
        if not row:
            abort(404)
        c.execute('UPDATE notifications SET read_at=COALESCE(read_at,?) WHERE id=? AND user_id=?',
                  (now_iso(), nid, current()['id']))
    return redirect(url_for('visit_detail', vid=row['visit_id']))


@app.post('/notifications/read-all')
@login_required
def notifications_read_all():
    with conn() as c:
        c.execute('UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL', (now_iso(), current()['id']))
    flash('Toutes les notifications ont été marquées comme lues.', 'success')
    return redirect(url_for('notifications_page'))


# --------------------------------------------------------------------------- connexion

def valid_username(name):
    return bool(re.fullmatch(r"[\w.@'\- ]{3,60}", name or ''))


@app.route('/setup', methods=['GET', 'POST'])
def setup():
    if one('SELECT COUNT(*) AS n FROM users')['n'] > 0:
        abort(404)
    if request.method == 'POST':
        setup_key = os.environ.get('SETUP_KEY', '')
        username = request.form.get('username', '').strip()
        if too_many_failures([('setup:' + client_ip(), LOGIN_MAX_PER_USER)]):
            flash('Trop de tentatives. Réessayez dans 15 minutes.', 'danger')
        elif not setup_key or not secrets.compare_digest(request.form.get('setup_key', ''), setup_key):
            record_failure('setup:' + client_ip())
            flash('Code d’installation incorrect ou non configuré.', 'danger')
        elif not valid_username(username):
            flash('Identifiant de 3 à 60 caractères (lettres, chiffres, point, tiret).', 'danger')
        elif len(request.form.get('password', '')) < 12:
            flash('Le mot de passe doit comporter au moins 12 caractères.', 'danger')
        else:
            with conn() as c:
                c.execute('INSERT INTO users(username,password_hash,role,password_changed_at) VALUES(?,?,?,?)',
                          (username, generate_password_hash(request.form['password']), 'admin', now_iso()))
            flash('Compte administrateur créé. Connectez-vous.', 'success')
            return redirect(url_for('login'))
    return render_template('setup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if one('SELECT COUNT(*) AS n FROM users')['n'] == 0:
        return redirect(url_for('setup'))
    if current():
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        user_key, ip_key = 'user:' + username.lower(), 'ip:' + client_ip()
        if too_many_failures([(user_key, LOGIN_MAX_PER_USER), (ip_key, LOGIN_MAX_PER_IP)]):
            flash('Trop de tentatives de connexion. Patientez 15 minutes ou contactez l’administrateur.', 'danger')
            return render_template('login.html'), 429
        u = one('SELECT * FROM users WHERE username=? AND active=1', (username,))
        if u and check_password_hash(u['password_hash'], request.form.get('password', '')):
            target = safe_next(request.args.get('next'))
            session.clear()
            session.permanent = True
            session['uid'] = u['id']
            session['av'] = u['auth_version'] or 0
            token()
            with conn() as c:
                c.execute('UPDATE users SET last_login_at=? WHERE id=?', (now_iso(), u['id']))
                c.execute('DELETE FROM login_failures WHERE key=?', (user_key,))
            if u['must_change_password']:
                return redirect(url_for('password'))
            return redirect(target or url_for('dashboard'))
        record_failure(user_key, ip_key)
        flash('Identifiants incorrects.', 'danger')
    return render_template('login.html')


@app.post('/logout')
def logout():
    session.clear()
    flash('Vous êtes déconnecté.', 'success')
    return redirect(url_for('login'))


@app.route('/mot-de-passe-oublie')
def forgot_password():
    return render_template('forgot_password.html', recovery_enabled=len(os.environ.get('ADMIN_RECOVERY_KEY', '')) >= 32)


@app.route('/recuperation-admin', methods=['GET', 'POST'])
def admin_emergency_recovery():
    recovery_key = os.environ.get('ADMIN_RECOVERY_KEY', '')
    if len(recovery_key) < 32:
        abort(404, 'Récupération administrateur non configurée.')
    if request.method == 'POST':
        key = 'recovery:' + client_ip()
        username = request.form.get('username', '').strip()
        pwd = request.form.get('new_password', '')
        user = one("SELECT id FROM users WHERE username=? AND role='admin' AND active=1", (username,))
        if too_many_failures([(key, LOGIN_MAX_PER_USER)]):
            flash('Trop de tentatives. Réessayez dans 15 minutes.', 'danger')
        elif not secrets.compare_digest(request.form.get('recovery_key', ''), recovery_key) or not user:
            record_failure(key)
            flash('Informations de récupération incorrectes.', 'danger')
        elif len(pwd) < 12 or pwd != request.form.get('confirm_password', ''):
            flash('Mot de passe de 12 caractères minimum et confirmation identique obligatoires.', 'danger')
        else:
            with conn() as c:
                c.execute('''UPDATE users SET password_hash=?,must_change_password=0,password_changed_at=?,
                             auth_version=COALESCE(auth_version,0)+1 WHERE id=?''',
                          (generate_password_hash(pwd), now_iso(), user['id']))
                log(c, 'RECOVERY_PASSWORD', 'user', user['id'], 'Clé de secours administrateur')
            session.clear()
            flash('Mot de passe administrateur remplacé. Connectez-vous.', 'success')
            return redirect(url_for('login'))
    return render_template('admin_recovery.html')


@app.route('/password', methods=['GET', 'POST'])
@login_required
def password():
    me = current()
    forced = bool(me['must_change_password'])
    if request.method == 'POST':
        u = one('SELECT password_hash FROM users WHERE id=?', (me['id'],))
        new = request.form.get('new', '')
        if not forced and not check_password_hash(u['password_hash'], request.form.get('old', '')):
            flash('Ancien mot de passe incorrect.', 'danger')
        elif len(new) < 12 or new != request.form.get('confirm', ''):
            flash('Choisissez 12 caractères minimum et confirmez le nouveau mot de passe.', 'danger')
        elif check_password_hash(u['password_hash'], new):
            flash('Le nouveau mot de passe doit être différent de l’actuel.', 'danger')
        else:
            with conn() as c:
                c.execute('''UPDATE users SET password_hash=?,must_change_password=0,password_changed_at=?,
                             auth_version=COALESCE(auth_version,0)+1 WHERE id=?''',
                          (generate_password_hash(new), now_iso(), me['id']))
                av = c.execute('SELECT auth_version FROM users WHERE id=?', (me['id'],)).fetchone()[0]
                log(c, 'CHANGE_PASSWORD', 'user', me['id'])
            session['av'] = av   # la session courante reste ouverte, les autres sont fermées
            flash('Mot de passe modifié. Vos autres sessions ouvertes ont été déconnectées.', 'success')
            return redirect(url_for('dashboard'))
    return render_template('password.html', forced=forced)


# --------------------------------------------------------------------------- tableau de bord

@app.route('/')
@login_required
def dashboard():
    me = current()
    year = request.args.get('year', str(date.today().year))
    if not year.isdigit() or len(year) != 4:
        year = str(date.today().year)
    own = me['role'] == 'controleur'
    vf, vp = (' AND created_by=?', (me['id'],)) if own else ('', ())
    stats = one(f'''SELECT
        (SELECT COUNT(*) FROM sites WHERE archived_at IS NULL) sites,
        (SELECT COUNT(*) FROM sites WHERE archived_at IS NULL AND situation='ACTIF') sites_actifs,
        (SELECT COALESCE(SUM(agent_count),0) FROM sites WHERE archived_at IS NULL AND situation='ACTIF') agents,
        (SELECT COUNT(*) FROM sites WHERE archived_at IS NULL AND situation='ACTIF' AND agent_count IS NULL) sites_sans_effectif,
        (SELECT COUNT(*) FROM visits WHERE substr(visit_date,1,4)=?{vf}) total,
        (SELECT COUNT(*) FROM visits WHERE substr(visit_date,1,4)=? AND status='VALIDÉE'{vf}) validated,
        (SELECT COUNT(*) FROM visits WHERE status='EN ATTENTE'{vf}) pending,
        (SELECT COUNT(DISTINCT v.site_id) FROM visits v JOIN sites s ON s.id=v.site_id
           WHERE substr(v.visit_date,1,4)=? AND v.status='VALIDÉE' AND s.archived_at IS NULL AND s.situation='ACTIF') covered''',
                (year, *vp, year, *vp, *vp, year))
    monthly = many(f'''SELECT substr(visit_date,6,2) month, COUNT(*) total,
                       SUM(CASE WHEN status='VALIDÉE' THEN 1 ELSE 0 END) valid
                       FROM visits WHERE substr(visit_date,1,4)=?{vf} GROUP BY month ORDER BY month''', (year, *vp))
    recent = many(f'''SELECT v.*,s.code,s.name,u.username approver FROM visits v JOIN sites s ON s.id=v.site_id
                      LEFT JOIN users u ON u.id=v.approved_by WHERE 1=1{vf.replace('created_by', 'v.created_by')}
                      ORDER BY v.id DESC LIMIT 10''', vp)
    # Sites actifs dont la dernière visite validée est la plus ancienne (ou inexistante).
    priority = many('''SELECT s.id,s.code,s.name,z.name zone_name,
                         (SELECT MAX(visit_date) FROM visits v WHERE v.site_id=s.id AND v.status='VALIDÉE') last_visit
                       FROM sites s LEFT JOIN zones z ON z.id=s.zone_id
                       WHERE s.archived_at IS NULL AND s.situation='ACTIF'
                       ORDER BY last_visit IS NOT NULL, last_visit, s.code LIMIT 10''')
    priority = [dict(r, days=max(0, (date.today() - date.fromisoformat(r['last_visit'])).days) if r['last_visit'] else None)
                for r in priority]
    years = sorted({int(r['y']) for r in many("SELECT DISTINCT substr(visit_date,1,4) y FROM visits") if str(r['y']).isdigit()}
                   | {date.today().year, int(year)}, reverse=True)
    return render_template('dashboard.html', stats=stats, monthly={int(r['month']): r for r in monthly},
                           recent=recent, year=year, years=years, months=MONTHS, priority=priority, own=own)


# --------------------------------------------------------------------------- zones

def zone_responsable_input(form):
    """Compte utilisateur responsable de la zone (destinataire des relances)."""
    value = form.get('responsable_user_id', '')
    if not value:
        return None
    if not value.isdigit() or not one('SELECT id FROM users WHERE id=? AND active=1', (value,)):
        raise ValueError('Compte responsable invalide.')
    return int(value)


def active_users():
    return many('SELECT id,username,role FROM users WHERE active=1 ORDER BY username')


@app.route('/zones', methods=['GET', 'POST'])
@login_required
def zones():
    if request.method == 'POST':
        if current()['role'] not in SITE_EDITORS:
            abort(403)
        name = request.form.get('name', '').strip()
        responsable = request.form.get('responsable', '').strip()
        try:
            if not name or len(name) > 120 or len(responsable) > 200:
                raise ValueError('Le nom de la zone est obligatoire (120 caractères maximum).')
            uid = zone_responsable_input(request.form)
            with conn() as c:
                cur = c.execute('INSERT INTO zones(name,responsable,responsable_user_id,created_at) VALUES(?,?,?,?)',
                                (name, responsable, uid, now_iso()))
                log(c, 'CREATE', 'zone', cur.lastrowid, name)
            flash('Zone créée.', 'success')
            return redirect(url_for('zones'))
        except ValueError as e:
            flash(str(e), 'danger')
        except sqlite3.IntegrityError:
            flash('Cette zone existe déjà.', 'danger')
    rows = many('''SELECT z.*,u.username responsable_compte,
                     SUM(CASE WHEN s.id IS NOT NULL AND s.archived_at IS NULL THEN 1 ELSE 0 END) count_sites,
                     COUNT(s.id) count_all,
                     COALESCE(SUM(CASE WHEN s.archived_at IS NULL AND s.situation='ACTIF' THEN s.agent_count END),0) agents
                   FROM zones z LEFT JOIN sites s ON s.zone_id=z.id LEFT JOIN users u ON u.id=z.responsable_user_id
                   GROUP BY z.id ORDER BY z.name''')
    return render_template('zones.html', zones=rows, users=active_users())


@app.route('/zones/<int:zid>/edit', methods=['GET', 'POST'])
@role_required(*SITE_EDITORS)
def zone_edit(zid):
    z = one('SELECT * FROM zones WHERE id=?', (zid,))
    if not z:
        abort(404)
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        try:
            if not name or len(name) > 120:
                raise ValueError('Nom obligatoire (120 caractères maximum).')
            uid = zone_responsable_input(request.form)
            with conn() as c:
                c.execute('UPDATE zones SET name=?,responsable=?,responsable_user_id=? WHERE id=?',
                          (name, request.form.get('responsable', '').strip()[:200], uid, zid))
                log(c, 'UPDATE', 'zone', zid, json.dumps({'nom': name, 'compte_responsable': uid}, ensure_ascii=False))
            flash('Zone modifiée.', 'success')
            return redirect(url_for('zones'))
        except ValueError as e:
            flash(str(e), 'danger')
        except sqlite3.IntegrityError:
            flash('Cette zone existe déjà.', 'danger')
    return render_template('zone_edit.html', z=z, users=active_users())


@app.post('/zones/<int:zid>/delete')
@role_required(*SITE_EDITORS)
def zone_delete(zid):
    with conn() as c:
        z = c.execute('SELECT * FROM zones WHERE id=?', (zid,)).fetchone()
        if not z:
            abort(404)
        if c.execute('SELECT 1 FROM sites WHERE zone_id=?', (zid,)).fetchone():
            flash('Cette zone contient encore des sites (y compris archivés). Réaffectez-les d’abord.', 'danger')
            return redirect(url_for('zones'))
        c.execute('DELETE FROM zones WHERE id=?', (zid,))
        log(c, 'DELETE', 'zone', zid, json.dumps(dict(z), ensure_ascii=False))
    flash(f'Zone « {z["name"]} » supprimée.', 'success')
    return redirect(url_for('zones'))


# --------------------------------------------------------------------------- sites

def site_form_values(form):
    code = form.get('code', '').strip().upper()
    name = form.get('name', '').strip()
    situation = form.get('situation', 'ACTIF')
    if not code or not name:
        raise ValueError('Code et nom obligatoires.')
    if len(code) > 80 or len(name) > 200:
        raise ValueError('Code (80) ou nom (200 caractères) trop long.')
    if situation not in ('ACTIF', 'INACTIF'):
        raise ValueError('Situation invalide.')
    return {'code': code, 'name': name, 'quartier': form.get('quartier', '').strip()[:200],
            'responsable': form.get('responsable', '').strip()[:200], 'client': form.get('client', '').strip()[:200],
            'situation': situation, 'observations': form.get('observations', '').strip()[:2000],
            'zone_id': selected_zone(form.get('zone_id', ''))}


@app.route('/sites', methods=['GET', 'POST'])
@login_required
def sites():
    if request.method == 'POST':
        if current()['role'] not in SITE_EDITORS:
            abort(403)
        try:
            values = site_form_values(request.form)
            values['created_at'] = now_iso()
            with conn() as c:
                cols = ','.join(values)
                cur = c.execute(f'INSERT INTO sites({cols}) VALUES({",".join("?" for _ in values)})', list(values.values()))
                log(c, 'CREATE', 'site', cur.lastrowid, values['code'])
            flash(f'Site {values["code"]} enregistré.', 'success')
            return redirect(url_for('sites'))
        except ValueError as e:
            flash(str(e), 'danger')
        except sqlite3.IntegrityError:
            flash('Ce code site existe déjà.', 'danger')
    q = request.args.get('q', '').strip()[:200]
    zone = request.args.get('zone', type=int)
    situation = request.args.get('situation', '')
    if situation not in ('', 'ACTIF', 'INACTIF'):
        situation = ''
    archived = request.args.get('archived') == '1' and current()['role'] == 'admin'
    rows = many('''SELECT s.*,z.name zone_name,u.username agents_updated_by,
                      (SELECT COUNT(*) FROM visits v WHERE v.site_id=s.id) visits_count,
                      (SELECT MAX(visit_date) FROM visits v WHERE v.site_id=s.id AND v.status='VALIDÉE') last_visit,
                      (SELECT COUNT(*) FROM site_agents a WHERE a.site_id=s.id) named_count
                   FROM sites s LEFT JOIN zones z ON z.id=s.zone_id
                   LEFT JOIN users u ON u.id=s.agent_count_updated_by
                   WHERE (s.code LIKE ? OR s.name LIKE ? OR s.client LIKE ? OR s.quartier LIKE ?)
                     AND (? IS NULL OR s.zone_id=?) AND (?='' OR s.situation=?)
                     AND s.archived_at IS ''' + ('NOT NULL' if archived else 'NULL') + ' ORDER BY s.code',
                (f'%{q}%',) * 4 + (zone, zone, situation, situation))
    total_agents = sum(r['agent_count'] or 0 for r in rows if r['situation'] == 'ACTIF')
    return render_template('sites.html', sites=rows, q=q, zone=zone, zones=all_zones(), archived=archived,
                           situation=situation, total_agents=total_agents)


@app.route('/sites/<int:sid>/edit', methods=['GET', 'POST'])
@role_required(*SITE_EDITORS)
def site_edit(sid):
    s = one('SELECT * FROM sites WHERE id=?', (sid,))
    if not s:
        abort(404)
    if s['archived_at']:
        abort(409, 'Ce site est archivé. Restaurez-le avant modification.')
    if request.method == 'POST':
        try:
            values = site_form_values(request.form)
            with conn() as c:
                c.execute(f'UPDATE sites SET {",".join(k + "=?" for k in values)} WHERE id=?', [*values.values(), sid])
                changes = {k: [s[k], v] for k, v in values.items() if s[k] != v}
                log(c, 'UPDATE', 'site', sid, json.dumps(changes, ensure_ascii=False))
            flash('Site mis à jour.', 'success')
            return redirect(url_for('sites'))
        except ValueError as e:
            flash(str(e), 'danger')
        except sqlite3.IntegrityError:
            flash('Code déjà utilisé.', 'danger')
    return render_template('site_edit.html', s=s, zones=all_zones())


@app.post('/sites/<int:sid>/agents')
@role_required(*MANAGERS)
def update_site_agents(sid):
    value = request.form.get('agent_count', '').strip()
    if not value.isdecimal() or len(value) > 5 or int(value) > 10000:
        flash('Indiquez un nombre d’agents compris entre 0 et 10 000.', 'danger')
        return redirect(request.referrer or url_for('sites'))
    with conn() as c:
        site = c.execute('SELECT code,agent_count,archived_at FROM sites WHERE id=?', (sid,)).fetchone()
        if not site:
            abort(404)
        if site['archived_at']:
            abort(409, 'Ce site est archivé.')
        new_value = int(value)
        c.execute('''UPDATE sites SET agent_count=?,agent_count_updated_by=?,agent_count_updated_at=?
                     WHERE id=? AND archived_at IS NULL''', (new_value, current()['id'], now_iso(), sid))
        log(c, 'EFFECTIF', 'site', sid, json.dumps({'avant': site['agent_count'], 'apres': new_value}, ensure_ascii=False))
    flash(f'Effectif du site {site["code"]} enregistré : {new_value} agent(s).', 'success')
    return redirect(safe_next(request.form.get('back')) or url_for('sites'))


@app.post('/sites/<int:sid>/archive')
@role_required('admin')
def site_archive(sid):
    if request.form.get('confirm') != 'SUPPRIMER':
        abort(400, 'Confirmation obligatoire.')
    motif = request.form.get('motif', '').strip()
    if not motif or len(motif) > 500:
        abort(400, 'Indiquez un motif (500 caractères maximum).')
    with conn() as c:
        site = c.execute('SELECT * FROM sites WHERE id=?', (sid,)).fetchone()
        if not site:
            abort(404)
        if site['archived_at']:
            abort(409, 'Site déjà retiré du répertoire actif.')
        c.execute('UPDATE sites SET archived_at=?,archived_by=?,archive_reason=? WHERE id=?',
                  (now_iso(), current()['id'], motif, sid))
        log(c, 'ARCHIVE', 'site', sid, json.dumps({'site': dict(site), 'motif': motif}, ensure_ascii=False))
    flash('Site supprimé du répertoire actif. Les rapports sont préservés et le site peut être restauré.', 'success')
    return redirect(url_for('sites'))


@app.post('/sites/<int:sid>/restore')
@role_required('admin')
def site_restore(sid):
    with conn() as c:
        site = c.execute('SELECT code,archived_at FROM sites WHERE id=?', (sid,)).fetchone()
        if not site:
            abort(404)
        if not site['archived_at']:
            abort(409, 'Site non archivé.')
        c.execute('UPDATE sites SET archived_at=NULL,archived_by=NULL,archive_reason=NULL WHERE id=?', (sid,))
        log(c, 'RESTORE', 'site', sid)
    flash('Site restauré.', 'success')
    return redirect(url_for('sites', archived='1'))


@app.post('/sites/<int:sid>/delete-permanently')
@role_required('admin')
def site_delete_permanently(sid):
    if request.form.get('confirm') != 'EFFACER':
        abort(400, 'Confirmation obligatoire.')
    with conn() as c:
        site = c.execute('SELECT * FROM sites WHERE id=?', (sid,)).fetchone()
        if not site:
            abort(404)
        if not site['archived_at']:
            abort(409, 'Archivez d’abord le site.')
        if c.execute('SELECT 1 FROM site_agents WHERE site_id=?', (sid,)).fetchone():
            abort(409, 'Ce site possède des agents affectés.')
        if c.execute('SELECT 1 FROM visits WHERE site_id=?', (sid,)).fetchone():
            abort(409, 'Ce site possède des rapports de visite : suppression définitive interdite.')
        log(c, 'DELETE', 'site', sid, json.dumps(dict(site), ensure_ascii=False))
        c.execute('DELETE FROM sites WHERE id=?', (sid,))
    flash('Site définitivement supprimé : aucun rapport de visite n’était lié.', 'success')
    return redirect(url_for('sites', archived='1'))


# --------------------------------------------------------------------------- visites

def parse_visit_date(value):
    try:
        d = date.fromisoformat(value or '')
    except ValueError:
        raise ValueError('Date invalide.')
    if d > date.today():
        raise ValueError('La date de visite ne peut pas être dans le futur.')
    if d.year < 2000:
        raise ValueError('Date invalide.')
    return d.isoformat()


def create_visit_records(form):
    site_ids = form.getlist('site_ids') or [form.get('site_id', '')]
    if not 1 <= len(site_ids) <= 100 or any(not x.isdigit() for x in site_ids):
        raise ValueError('Sélectionnez de 1 à 100 sites valides.')
    ids = list(dict.fromkeys(map(int, site_ids)))
    if len(ids) != len(site_ids):
        raise ValueError('Un site est coché plusieurs fois.')
    visit_date = parse_visit_date(form.get('visit_date', ''))
    effected = form.get('effected', '1')
    if effected not in ('0', '1'):
        raise ValueError('État de visite invalide.')
    obs = form.get('observations', '').strip()
    ctl = form.get('controleur', '').strip() or current()['username']
    if len(obs) > 10000 or len(ctl) > 200:
        raise ValueError('Texte trop long.')
    with conn() as c:
        ph = ','.join('?' for _ in ids)
        found = {r['id']: r for r in c.execute(
            f"SELECT id,code,name FROM sites WHERE id IN ({ph}) AND situation='ACTIF' AND archived_at IS NULL", ids)}
        if len(found) != len(ids):
            raise ValueError('Site inconnu ou inactif.')
        for sid in ids:
            cur = c.execute('''INSERT INTO visits(site_id,visit_date,controleur,effected,observations,created_by,created_at)
                               VALUES(?,?,?,?,?,?,?)''',
                            (sid, visit_date, ctl, int(effected), obs, current()['id'], now_iso()))
            log(c, 'CREATE', 'visit', cur.lastrowid, 'Déclaration multiple' if len(ids) > 1 else '')
            site = found[sid]
            notify(c, cur.lastrowid, 'NEW_VISIT', 'Nouveau rapport de visite',
                   f"{current()['username']} a déclaré une visite pour {site['code']} · {site['name']}.")
    return len(ids)


def apply_decision(c, vid, status, note):
    """Enregistre une décision. Renvoie un message d'erreur ou None si tout s'est bien passé."""
    r = c.execute('SELECT v.*,s.code,s.name FROM visits v JOIN sites s ON s.id=v.site_id WHERE v.id=?', (vid,)).fetchone()
    if not r:
        return 'Visite introuvable.'
    if r['status'] != 'EN ATTENTE':
        return f'Visite n° {vid} déjà traitée.'
    if not r['effected'] and status == 'VALIDÉE':
        return f'Visite n° {vid} non effectuée : elle ne peut pas être validée.'
    updated = c.execute("UPDATE visits SET status=?,approved_by=?,approved_at=?,approval_note=? WHERE id=? AND status='EN ATTENTE'",
                        (status, current()['id'], now_iso(), note, vid))
    if not updated.rowcount:
        return f"Visite n° {vid} vient d'être traitée."
    log(c, status, 'visit', vid, note)
    notify(c, vid, 'DECISION', 'Visite ' + status.lower(),
           f"{current()['username']} a marqué {r['code']} · {r['name']} comme {status.lower()}."
           + (f' Motif : {note}' if note else ''), creator_id=r['created_by'])
    return None


@app.route('/visits', methods=['GET', 'POST'])
@login_required
def visits():
    me = current()
    if request.method == 'POST':
        if me['role'] == 'lecture':
            abort(403)
        try:
            count = create_visit_records(request.form)
        except ValueError as e:
            flash(str(e), 'danger')
        else:
            flash(f'{count} visite(s) indépendante(s) enregistrée(s).', 'success')
            return redirect(url_for('visits'))
    status = request.args.get('status', '')
    day = request.args.get('date', '')
    site = request.args.get('site', '').strip()[:200]
    where, params = ['1=1'], []
    if me['role'] == 'controleur':
        where.append('v.created_by=?'); params.append(me['id'])
    if status in STATUSES:
        where.append('v.status=?'); params.append(status)
    if re.fullmatch(r'\d{4}-\d{2}-\d{2}', day):
        where.append('v.visit_date=?'); params.append(day)
    else:
        day = ''
    if site:
        where.append('(s.code LIKE ? OR s.name LIKE ?)'); params.extend([f'%{site}%', f'%{site}%'])
    base = ' FROM visits v JOIN sites s ON s.id=v.site_id LEFT JOIN users u ON u.id=v.approved_by WHERE ' + ' AND '.join(where)
    total = one('SELECT COUNT(*) n' + base, params)['n']
    page, pages = page_args(total, VISITS_PER_PAGE)
    rows = many('SELECT v.*,s.code,s.name,u.username approver' + base +
                ' ORDER BY v.visit_date DESC,v.id DESC LIMIT ? OFFSET ?', params + [VISITS_PER_PAGE, (page - 1) * VISITS_PER_PAGE])
    sites_list = many("""SELECT s.id,s.code,s.name,z.name zone_name FROM sites s LEFT JOIN zones z ON z.id=s.zone_id
                         WHERE s.situation='ACTIF' AND s.archived_at IS NULL ORDER BY s.code""")
    return render_template('visits.html', visits=rows, sites=sites_list, total=total, page=page, pages=pages,
                           filters={'status': status, 'date': day, 'site': site})


@app.route('/visits/declarer-plusieurs', methods=['GET', 'POST'])
@role_required('admin', 'coordinateur', 'securite', 'dga', 'controleur')
def visit_multiple():
    # Conservé pour les anciens liens : la page Visites permet désormais la déclaration multiple.
    if request.method == 'POST':
        try:
            n = create_visit_records(request.form)
        except ValueError as e:
            flash(str(e), 'danger')
        else:
            flash(f'{n} visites distinctes enregistrées.', 'success')
            return redirect(url_for('visits'))
    return redirect(url_for('visits') + '#declarer')


@app.route('/visits/<int:vid>', methods=['GET'])
@login_required
def visit_detail(vid):
    v = one('''SELECT v.*,s.code,s.name,s.zone_id,s.quartier,s.client,s.agent_count,z.name zone_name,
                      u.username approver,creator.username saisi_par
               FROM visits v JOIN sites s ON s.id=v.site_id LEFT JOIN zones z ON z.id=s.zone_id
               LEFT JOIN users u ON u.id=v.approved_by LEFT JOIN users creator ON creator.id=v.created_by
               WHERE v.id=?''', (vid,))
    if not v:
        abort(404)
    if current()['role'] == 'controleur' and v['created_by'] != current()['id']:
        abort(403)
    messages = many('''SELECT m.*,u.username,u.role FROM visit_messages m JOIN users u ON u.id=m.user_id
                       WHERE m.visit_id=? ORDER BY m.id''', (vid,))
    history = many('''SELECT a.action,a.created_at,a.details,u.username FROM audit a LEFT JOIN users u ON u.id=a.user_id
                      WHERE a.entity='visit' AND a.entity_id=? AND a.action IN ('VALIDÉE','REJETÉE','ANNULATION_VALIDATION')
                      ORDER BY a.id DESC''', (vid,))
    history_items = []
    for item in history:
        row = dict(item)
        row['reason'] = ''
        if row['action'] == 'ANNULATION_VALIDATION':
            try:
                row['reason'] = json.loads(row['details']).get('motif', '')
            except (TypeError, ValueError, AttributeError):
                row['reason'] = 'Motif conservé dans le journal'
        history_items.append(row)
    # Marquer automatiquement comme lues les notifications de cette visite.
    with conn() as c:
        c.execute('UPDATE notifications SET read_at=? WHERE user_id=? AND visit_id=? AND read_at IS NULL',
                  (now_iso(), current()['id'], vid))
    return render_template('visit_detail.html', v=v, messages=messages, history=history_items)


@app.post('/visits/<int:vid>/messages')
@login_required
def visit_message(vid):
    v = one('SELECT v.id,v.created_by,s.code,s.name FROM visits v JOIN sites s ON s.id=v.site_id WHERE v.id=?', (vid,))
    if not v:
        abort(404)
    if current()['role'] == 'lecture' or (current()['role'] == 'controleur' and v['created_by'] != current()['id']):
        abort(403)
    message = request.form.get('message', '').strip()
    if not message or len(message) > 4000:
        flash('Message obligatoire (4 000 caractères maximum).', 'danger')
    else:
        with conn() as c:
            cur = c.execute('INSERT INTO visit_messages(visit_id,user_id,message,created_at) VALUES(?,?,?,?)',
                            (vid, current()['id'], message, now_iso()))
            log(c, 'MESSAGE', 'visit', vid, str(cur.lastrowid))
            notify(c, vid, 'MESSAGE', 'Nouvelle réponse sur une visite',
                   f"{current()['username']} a répondu au rapport du site {v['code']} · {v['name']}.",
                   creator_id=v['created_by'])
        flash('Réponse enregistrée.', 'success')
    return redirect(url_for('visit_detail', vid=vid) + '#conversation')


@app.route('/visits/<int:vid>/edit', methods=['GET', 'POST'])
@role_required('controleur')
def visit_edit(vid):
    v = one('SELECT v.*,s.code,s.name FROM visits v JOIN sites s ON s.id=v.site_id WHERE v.id=?', (vid,))
    if not v:
        abort(404)
    if v['created_by'] != current()['id']:
        abort(403)
    if v['status'] != 'EN ATTENTE':
        abort(409, 'Visite déjà traitée : elle ne peut plus être modifiée.')
    if request.method == 'POST':
        sid = request.form.get('site_id', '')
        eff = request.form.get('effected', '1')
        obs = request.form.get('observations', '').strip()
        try:
            when = parse_visit_date(request.form.get('visit_date', ''))
            if not sid.isdigit() or not one("SELECT id FROM sites WHERE id=? AND ((situation='ACTIF' AND archived_at IS NULL) OR id=?)",
                                            (sid, v['site_id'])):
                raise ValueError('Site invalide.')
            if eff not in ('0', '1') or len(obs) > 10000:
                raise ValueError('Saisie invalide.')
        except ValueError as e:
            flash(str(e), 'danger')
        else:
            with conn() as c:
                result = c.execute("""UPDATE visits SET site_id=?,visit_date=?,effected=?,observations=?
                                      WHERE id=? AND status='EN ATTENTE' AND created_by=?""",
                                   (int(sid), when, int(eff), obs, vid, current()['id']))
                if result.rowcount:
                    log(c, 'UPDATE', 'visit', vid, 'Modification avant validation')
            if not result.rowcount:
                abort(409, 'Visite devenue non modifiable.')
            flash('Visite modifiée.', 'success')
            return redirect(url_for('visit_detail', vid=vid))
    sites_list = many("SELECT id,code,name FROM sites WHERE (situation='ACTIF' AND archived_at IS NULL) OR id=? ORDER BY code",
                      (v['site_id'],))
    return render_template('visit_edit.html', v=v, sites=sites_list)


@app.post('/visits/<int:vid>/delete')
@role_required(*MANAGERS)
def visit_delete(vid):
    if request.form.get('confirm') != 'SUPPRIMER':
        abort(400, 'Confirmation obligatoire.')
    motif = request.form.get('motif', '').strip()
    if not motif or len(motif) > 500:
        abort(400, 'Motif obligatoire (500 caractères maximum).')
    with conn() as c:
        v = c.execute('SELECT * FROM visits WHERE id=?', (vid,)).fetchone()
        if not v:
            abort(404)
        if v['status'] != 'EN ATTENTE':
            abort(409, 'Visite déjà traitée.')
        messages = [dict(r) for r in c.execute('SELECT user_id,message,created_at FROM visit_messages WHERE visit_id=?', (vid,))]
        snapshot = {'visite': dict(v), 'messages': messages, 'motif': motif, 'deleted_by': current()['username']}
        result = c.execute("DELETE FROM visits WHERE id=? AND status='EN ATTENTE'", (vid,))
        if not result.rowcount:
            abort(409, 'Impossible de supprimer la visite.')
        log(c, 'DELETE', 'visit', vid, json.dumps(snapshot, ensure_ascii=False))
    flash('Visite supprimée et opération journalisée.', 'success')
    return redirect(url_for('visits'))


def decision_inputs():
    status = request.form.get('status')
    if status not in ('VALIDÉE', 'REJETÉE'):
        abort(400, 'Décision invalide.')
    note = request.form.get('note', '').strip()[:1000]
    return status, note


@app.post('/visits/<int:vid>/decision')
@role_required(*APPROVERS)
def decision(vid):
    status, note = decision_inputs()
    if status == 'REJETÉE' and not note:
        flash('Indiquez le motif du rejet : il sera transmis au contrôleur.', 'danger')
    else:
        with conn() as c:
            error = apply_decision(c, vid, status, note)
        flash(error or 'Décision enregistrée.', 'danger' if error else 'success')
    return redirect(safe_next(request.form.get('back')) or url_for('visit_detail', vid=vid))


@app.post('/visits/decision-groupee')
@role_required(*APPROVERS)
def bulk_decision():
    status, note = decision_inputs()
    ids = [int(x) for x in request.form.getlist('visit_ids') if x.isdigit()][:200]
    back = safe_next(request.form.get('back')) or url_for('visits', status='EN ATTENTE')
    if not ids:
        flash('Cochez au moins une visite.', 'danger')
        return redirect(back)
    if status == 'REJETÉE' and not note:
        flash('Indiquez le motif du rejet groupé.', 'danger')
        return redirect(back)
    done, errors = 0, []
    with conn() as c:
        for vid in dict.fromkeys(ids):
            error = apply_decision(c, vid, status, note)
            if error:
                errors.append(error)
            else:
                done += 1
    flash(f'{done} visite(s) {status.lower()}(s).', 'success' if done else 'danger')
    if errors:
        flash('Non traitées : ' + ' · '.join(errors[:5]) + (' …' if len(errors) > 5 else ''), 'danger')
    return redirect(back)


@app.post('/visits/<int:vid>/undo-validation')
@role_required(*APPROVERS)
def undo_validation(vid):
    motif = request.form.get('motif', '').strip()
    if not motif or len(motif) > 500:
        flash('Le motif d’annulation est obligatoire (500 caractères maximum).', 'danger')
        return redirect(url_for('visit_detail', vid=vid))
    with conn() as c:
        visit = c.execute('SELECT v.*,s.code,s.name FROM visits v JOIN sites s ON s.id=v.site_id WHERE v.id=?', (vid,)).fetchone()
        if not visit:
            abort(404)
        if visit['status'] != 'VALIDÉE':
            flash('Seules les visites validées peuvent être remises en attente.', 'danger')
            return redirect(url_for('visit_detail', vid=vid))
        previous = {key: visit[key] for key in ('status', 'approved_by', 'approved_at', 'approval_note')}
        changed = c.execute("""UPDATE visits SET status='EN ATTENTE',approved_by=NULL,approved_at=NULL,approval_note=''
                               WHERE id=? AND status='VALIDÉE'""", (vid,))
        if not changed.rowcount:
            abort(409, 'Cette validation a déjà été annulée.')
        log(c, 'ANNULATION_VALIDATION', 'visit', vid, json.dumps({'motif': motif, 'previous': previous}, ensure_ascii=False))
        notify(c, vid, 'UNDO_VALIDATION', 'Validation annulée',
               f"{current()['username']} a annulé la validation du site {visit['code']} · {visit['name']}. Motif : {motif}",
               creator_id=visit['created_by'])
    flash('Validation annulée : la visite est de nouveau EN ATTENTE.', 'success')
    return redirect(url_for('visit_detail', vid=vid))


# --------------------------------------------------------------------------- rapports

REPORT_HEADERS = ['N° rapport', 'Date', 'Code site', 'Nom site', 'Zone', 'Effectif actuel', 'Contrôleur', 'Saisi par',
                  'Visité', 'Observations', 'Statut', 'Validateur', 'Date validation', 'Commentaire décision']


@app.route('/reports')
@login_required
def reports():
    today = date.today()
    start = request.args.get('start') or today.replace(day=1).isoformat()
    end = request.args.get('end') or today.isoformat()
    try:
        if date.fromisoformat(start) > date.fromisoformat(end):
            raise ValueError
    except ValueError:
        flash('Période invalide : la date de début doit précéder la date de fin.', 'danger')
        start, end = today.replace(day=1).isoformat(), today.isoformat()
    ctl = request.args.get('controleur', '').strip()[:200]
    site = request.args.get('site', '').strip()[:200]
    status = request.args.get('status', '').strip()
    zone = request.args.get('zone', type=int)
    effected = request.args.get('effected', '1')
    if effected not in ('0', '1', 'all'):
        effected = '1'
    if status not in ('', *STATUSES):
        status = ''
    filters, params = ['v.visit_date BETWEEN ? AND ?'], [start, end]
    if current()['role'] == 'controleur':
        filters.append('v.created_by=?'); params.append(current()['id'])
    if ctl:
        filters.append('v.controleur=?'); params.append(ctl)
    if site:
        filters.append('(s.code LIKE ? OR s.name LIKE ?)'); params.extend([f'%{site}%', f'%{site}%'])
    if status:
        filters.append('v.status=?'); params.append(status)
    if zone:
        filters.append('s.zone_id=?'); params.append(zone)
    if effected != 'all':
        filters.append('v.effected=?'); params.append(int(effected))
    rows = many('''SELECT v.id,v.visit_date,s.code,s.name,z.name zone_name,s.agent_count agents_actuels,
                          v.controleur,v.effected,v.observations,v.status,v.approval_note,
                          u.username approver,v.approved_at,creator.username saisi_par
                   FROM visits v JOIN sites s ON s.id=v.site_id
                   LEFT JOIN zones z ON z.id=s.zone_id
                   LEFT JOIN users u ON u.id=v.approved_by
                   LEFT JOIN users creator ON creator.id=v.created_by
                   WHERE ''' + ' AND '.join(filters) + ' ORDER BY v.visit_date DESC,v.id DESC LIMIT 5000', params)
    export = request.args.get('export')
    if export in ('csv', 'xlsx'):
        table = [[r['id'], format_dt(r['visit_date']), r['code'], r['name'], r['zone_name'] or '', r['agents_actuels'],
                  r['controleur'], r['saisi_par'] or '', 'Oui' if r['effected'] else 'Non', r['observations'] or '',
                  r['status'], r['approver'] or '', format_dt(r['approved_at']) if r['approved_at'] else '',
                  r['approval_note'] or ''] for r in rows]
        name = f'rapports_controleurs_saba_{start}_{end}'
        if export == 'xlsx':
            return Response(make_xlsx(REPORT_HEADERS, table, 'Rapports'), mimetype=XLSX_MIME,
                            headers={'Content-Disposition': f'attachment; filename={name}.xlsx', 'Cache-Control': 'no-store'})
        out = io.StringIO()
        w = csv.writer(out, delimiter=';')
        w.writerow(REPORT_HEADERS)
        for row in table:
            w.writerow([csv_safe(x) for x in row])
        return Response('﻿' + out.getvalue(), mimetype='text/csv; charset=utf-8',
                        headers={'Content-Disposition': f'attachment; filename={name}.csv', 'Cache-Control': 'no-store'})
    controller_filter = 'WHERE v.created_by=?' if current()['role'] == 'controleur' else ''
    controller_params = (current()['id'],) if current()['role'] == 'controleur' else ()
    controllers = [r['controleur'] for r in many('SELECT DISTINCT v.controleur FROM visits v ' + controller_filter +
                                                 ' ORDER BY v.controleur', controller_params) if r['controleur']]
    summary = {'total': len(rows), 'sites': len({r['code'] for r in rows}),
               'valid': sum(r['status'] == 'VALIDÉE' for r in rows),
               'pending': sum(r['status'] == 'EN ATTENTE' for r in rows),
               'rejected': sum(r['status'] == 'REJETÉE' for r in rows)}
    return render_template('reports.html', rows=rows, start=start, end=end, controllers=controllers, zones=all_zones(),
                           zone=zone, filtre_controleur=ctl, filtre_site=site, effected=effected, status=status,
                           summary=summary)


# --------------------------------------------------------------------------- utilisateurs

def other_active_admins(c, uid):
    return c.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>?", (uid,)).fetchone()[0]


def users_page(**extra):
    rows = many('SELECT id,username,role,active,must_change_password,last_login_at,password_changed_at FROM users ORDER BY active DESC,username')
    response = app.make_response(render_template('users.html', users=rows, **extra))
    response.headers['Cache-Control'] = 'no-store, private'
    return response


@app.route('/users', methods=['GET', 'POST'])
@role_required('admin')
def users():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        pwd = request.form.get('password', '')
        role = request.form.get('role', '')
        if role not in ROLES or len(pwd) < 12 or not valid_username(username):
            flash('Identifiant (3 à 60 caractères), rôle et mot de passe de 12 caractères minimum obligatoires.', 'danger')
        else:
            try:
                with conn() as c:
                    exists = c.execute('SELECT 1 FROM users WHERE lower(username)=lower(?)', (username,)).fetchone()
                    if exists:
                        raise sqlite3.IntegrityError
                    cur = c.execute('INSERT INTO users(username,password_hash,role,must_change_password) VALUES(?,?,?,?)',
                                    (username, generate_password_hash(pwd), role,
                                     1 if request.form.get('force_change') else 0))
                    log(c, 'CREATE', 'user', cur.lastrowid, json.dumps({'username': username, 'role': role}, ensure_ascii=False))
                flash(f'Utilisateur « {username} » créé.', 'success')
                return redirect(url_for('users'))
            except sqlite3.IntegrityError:
                flash('Identifiant déjà utilisé.', 'danger')
    return users_page()


@app.post('/users/<int:uid>/reset-password')
@role_required('admin')
def user_reset_password(uid):
    if uid == current()['id']:
        flash('Pour votre propre compte, utilisez « Mot de passe ».', 'danger')
        return redirect(url_for('users'))
    temporary = secrets.token_urlsafe(12)
    with conn() as c:
        user = c.execute('SELECT username,active FROM users WHERE id=?', (uid,)).fetchone()
        if not user:
            abort(404)
        if not user['active']:
            abort(409, 'Compte inactif : réactivez-le d’abord.')
        c.execute('''UPDATE users SET password_hash=?,must_change_password=1,auth_version=COALESCE(auth_version,0)+1
                     WHERE id=?''', (generate_password_hash(temporary), uid))
        c.execute('DELETE FROM login_failures WHERE key=?', ('user:' + user['username'].lower(),))
        log(c, 'RESET_PASSWORD', 'user', uid, 'Réinitialisation par un administrateur')
    return users_page(temporary_secret=temporary, reset_username=user['username'])


@app.post('/users/<int:uid>/active')
@role_required('admin')
def user_toggle_active(uid):
    if uid == current()['id']:
        flash('Vous ne pouvez pas désactiver votre propre compte.', 'danger')
        return redirect(url_for('users'))
    with conn() as c:
        user = c.execute('SELECT username,role,active FROM users WHERE id=?', (uid,)).fetchone()
        if not user:
            abort(404)
        new_state = 0 if user['active'] else 1
        if not new_state and user['role'] == 'admin' and not other_active_admins(c, uid):
            flash('Impossible : il doit rester au moins un administrateur actif.', 'danger')
            return redirect(url_for('users'))
        c.execute('UPDATE users SET active=?,auth_version=COALESCE(auth_version,0)+1 WHERE id=?', (new_state, uid))
        log(c, 'ACTIVATE' if new_state else 'DEACTIVATE', 'user', uid, user['username'])
    flash(f'Compte « {user["username"]} » ' + ('réactivé.' if new_state else 'désactivé : il ne peut plus se connecter.'), 'success')
    return redirect(url_for('users'))


@app.post('/users/<int:uid>/role')
@role_required('admin')
def user_change_role(uid):
    role = request.form.get('role', '')
    if role not in ROLES:
        abort(400, 'Rôle invalide.')
    if uid == current()['id']:
        flash('Vous ne pouvez pas modifier votre propre rôle.', 'danger')
        return redirect(url_for('users'))
    with conn() as c:
        user = c.execute('SELECT username,role FROM users WHERE id=?', (uid,)).fetchone()
        if not user:
            abort(404)
        if user['role'] == role:
            return redirect(url_for('users'))
        if user['role'] == 'admin' and not other_active_admins(c, uid):
            flash('Impossible : il doit rester au moins un administrateur actif.', 'danger')
            return redirect(url_for('users'))
        c.execute('UPDATE users SET role=?,auth_version=COALESCE(auth_version,0)+1 WHERE id=?', (role, uid))
        log(c, 'ROLE', 'user', uid, json.dumps({'avant': user['role'], 'apres': role}, ensure_ascii=False))
    flash(f'Rôle de « {user["username"]} » : {ROLES[role]}.', 'success')
    return redirect(url_for('users'))


# --------------------------------------------------------------------------- administration

AUDIT_LABELS = {'CREATE': 'Création', 'UPDATE': 'Modification', 'DELETE': 'Suppression', 'ARCHIVE': 'Archivage',
                'RESTORE': 'Restauration', 'EFFECTIF': 'Effectif', 'IMPORT': 'Import', 'MESSAGE': 'Message',
                'VALIDÉE': 'Validation', 'REJETÉE': 'Rejet', 'ANNULATION_VALIDATION': 'Annulation de validation',
                'RESET_PASSWORD': 'Réinitialisation mot de passe', 'CHANGE_PASSWORD': 'Changement mot de passe',
                'RECOVERY_PASSWORD': 'Récupération admin', 'ACTIVATE': 'Réactivation', 'DEACTIVATE': 'Désactivation',
                'ROLE': 'Changement de rôle', 'BACKUP': 'Sauvegarde', 'AGENT_ADD': 'Ajout agent',
                'AGENT_EDIT': 'Modification agent', 'AGENT_DELETE': 'Suppression agent',
                'AGENT_TRANSFER': 'Transfert agent', 'AGENT_IMPORT': 'Import agents',
                'RELANCE': 'Relance sites non visités', 'RELANCE_TRAITEE': 'Relance traitée'}
ENTITY_LABELS = {'visit': 'Visite', 'site': 'Site', 'sites': 'Sites', 'zone': 'Zone', 'user': 'Utilisateur', 'database': 'Base'}


@app.route('/journal')
@role_required('admin')
def audit_log():
    entity = request.args.get('entity', '')
    action = request.args.get('action', '')
    who = request.args.get('user', type=int)
    where, params = ['1=1'], []
    if entity in ENTITY_LABELS:
        where.append('a.entity=?'); params.append(entity)
    if action in AUDIT_LABELS:
        where.append('a.action=?'); params.append(action)
    if who:
        where.append('a.user_id=?'); params.append(who)
    base = ' FROM audit a LEFT JOIN users u ON u.id=a.user_id WHERE ' + ' AND '.join(where)
    total = one('SELECT COUNT(*) n' + base, params)['n']
    page, pages = page_args(total, 100)
    rows = many('SELECT a.*,u.username' + base + ' ORDER BY a.id DESC LIMIT 100 OFFSET ?', params + [(page - 1) * 100])
    return render_template('audit.html', rows=rows, total=total, page=page, pages=pages, entity=entity, action=action,
                           who=who, users=many('SELECT id,username FROM users ORDER BY username'),
                           action_labels=AUDIT_LABELS, entity_labels=ENTITY_LABELS)


@app.get('/admin/sauvegarde')
@role_required('admin')
def backup_database():
    """Copie cohérente de la base (API de sauvegarde SQLite), même pendant l'utilisation."""
    with conn() as c:
        log(c, 'BACKUP', 'database', 0, 'Téléchargement de la sauvegarde')
    src = sqlite3.connect(DB, timeout=20)
    mem = sqlite3.connect(':memory:')
    try:
        src.backup(mem)
        data = mem.serialize()
    finally:
        mem.close()
        src.close()
    stamp = datetime.now().strftime('%Y%m%d_%H%M')
    return Response(data, mimetype='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename=saba_sauvegarde_{stamp}.sqlite3',
                             'Cache-Control': 'no-store'})


# --------------------------------------------------------------------------- import / export Excel & CSV

SITE_COLUMNS = ['code', 'nom', 'zone', 'quartier', 'responsable', 'client', 'situation', 'nombre_agents', 'observations']
XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
_XML_ILLEGAL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]')


def csv_safe(value):
    """Protège Excel contre l'injection de formules dans les exports CSV."""
    value = '' if value is None else str(value)
    if value.lstrip().startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
        return "'" + value
    return value


def site_export_rows():
    rows = many('''SELECT s.code,s.name nom,z.name zone,s.quartier,s.responsable,s.client,
                          s.situation,s.agent_count nombre_agents,s.observations
                   FROM sites s LEFT JOIN zones z ON z.id=s.zone_id
                   WHERE s.archived_at IS NULL ORDER BY s.code''')
    return [[r[k] if r[k] is not None else '' for k in SITE_COLUMNS] for r in rows]


def _col_letter(n):
    col = ''
    while n:
        n, rem = divmod(n - 1, 26)
        col = chr(65 + rem) + col
    return col


def make_xlsx(headers, rows, sheet_name='Sites'):
    """Classeur .xlsx autonome (sans dépendance) : en-tête en gras, figé et filtrable."""
    table = [headers] + [list(r) for r in rows]
    widths = [min(60, max(10, *(len(str(r[i])) + 2 for r in table if i < len(r) and r[i] is not None))) for i in range(len(headers))]
    xrows = []
    for rownum, row in enumerate(table, 1):
        style = ' s="1"' if rownum == 1 else ''
        cells = []
        for colnum, val in enumerate(row, 1):
            address = f'{_col_letter(colnum)}{rownum}'
            if isinstance(val, (int, float)) and not isinstance(val, bool) and rownum > 1:
                cells.append(f'<c r="{address}"><v>{val}</v></c>')
            else:
                text = xml_escape(_XML_ILLEGAL.sub('', '' if val is None else str(val)))
                cells.append(f'<c r="{address}" t="inlineStr"{style}><is><t xml:space="preserve">{text}</t></is></c>')
        xrows.append(f'<row r="{rownum}">' + ''.join(cells) + '</row>')
    cols = ''.join(f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(widths, 1))
    last = f'{_col_letter(len(headers))}{len(table)}'
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
             f'<sheetFormatPr defaultRowHeight="16"/><cols>{cols}</cols><sheetData>' + ''.join(xrows) +
             f'</sheetData><autoFilter ref="A1:{last}"/></worksheet>')
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
              '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
              '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
              '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
              '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
              '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
              '</styleSheet>')
    safe_name = xml_escape(re.sub(r'[\[\]:*?/\\]', '', sheet_name)[:31] or 'Feuille1')
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>')
        z.writestr('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr('xl/workbook.xml', f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="{safe_name}" sheetId="1" r:id="rId1"/></sheets><definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">\'{safe_name}\'!$A$1:${_col_letter(len(headers))}${len(table)}</definedName></definedNames></workbook>')
        z.writestr('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr('xl/worksheets/sheet1.xml', sheet)
        z.writestr('xl/styles.xml', styles)
    return out.getvalue()


def parse_xlsx_rows(data):
    ns = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        if len(names) > 250 or sum(x.file_size for x in z.infolist()) > 35 * 1024 * 1024:
            raise ValueError('Fichier Excel trop volumineux.')
        sheets = sorted((x for x in names if re.fullmatch(r'xl/worksheets/sheet\d+\.xml', x)),
                        key=lambda x: int(re.search(r'(\d+)\.xml$', x).group(1)))
        if not sheets:
            raise ValueError('Onglet Excel introuvable.')
        strings = []
        if 'xl/sharedStrings.xml' in names:
            shared = ET.fromstring(z.read('xl/sharedStrings.xml'))
            strings = [''.join(t.text or '' for t in si.findall('.//m:t', ns)) for si in shared.findall('m:si', ns)]
        root = ET.fromstring(z.read(sheets[0]))
        result = []
        for row in root.findall('.//m:sheetData/m:row', ns):
            values = {}
            for cell in row.findall('m:c', ns):
                match = re.match(r'([A-Z]+)', cell.get('r', ''))
                if not match:
                    continue
                index = 0
                for char in match.group(1):
                    index = index * 26 + ord(char) - 64
                index -= 1
                t = cell.get('t', '')
                v = cell.find('m:v', ns)
                if t == 'inlineStr':
                    value = ''.join(x.text or '' for x in cell.findall('.//m:t', ns))
                elif t == 's':
                    pos = int(v.text) if v is not None and v.text else -1
                    value = strings[pos] if 0 <= pos < len(strings) else ''
                else:
                    value = v.text if v is not None and v.text else ''
                    # Excel enregistre souvent 12 sous la forme 12.0
                    if re.fullmatch(r'-?\d+\.0+', value):
                        value = value.split('.')[0]
                values[index] = value
            if values:
                result.append([values.get(k, '') for k in range(min(max(values) + 1, 40))])
            if len(result) > 10002:
                raise ValueError('Maximum 10 000 lignes par import.')
        return result


def normalize_header(raw):
    txt = unicodedata.normalize('NFKD', str(raw or '')).encode('ascii', 'ignore').decode().lower()
    key = re.sub(r'[^a-z0-9]', '', txt)
    aliases = {'code': 'code', 'codesite': 'code', 'nom': 'nom', 'name': 'nom', 'nomsite': 'nom', 'nomdusite': 'nom',
               'site': 'nom', 'zone': 'zone', 'quartier': 'quartier', 'localisation': 'quartier',
               'responsable': 'responsable', 'client': 'client', 'situation': 'situation',
               'agents': 'nombre_agents', 'nombreagents': 'nombre_agents', 'nombreagent': 'nombre_agents',
               'nombredagents': 'nombre_agents', 'agentsaffectes': 'nombre_agents', 'effectif': 'nombre_agents',
               'effectifs': 'nombre_agents', 'agentcount': 'nombre_agents',
               'observations': 'observations', 'observation': 'observations'}
    return aliases.get(key)


def import_table(data, filename):
    if filename.lower().endswith('.xlsx'):
        raw = parse_xlsx_rows(data)
    else:
        try:
            content = data.decode('utf-8-sig')
        except UnicodeDecodeError:
            content = data.decode('cp1252')
        try:
            dialect = csv.Sniffer().sniff(content[:4096], delimiters=';,\t')
        except csv.Error:
            dialect = csv.excel
        raw = list(csv.reader(io.StringIO(content), dialect=dialect))
    if not raw:
        raise ValueError('Le fichier est vide.')
    headers = [normalize_header(x) for x in raw[0]]
    valid_headers = [x for x in headers if x]
    if 'code' not in valid_headers or 'nom' not in valid_headers:
        raise ValueError('Colonnes obligatoires : code et nom.')
    if len(valid_headers) != len(set(valid_headers)):
        raise ValueError('Colonnes en double dans le fichier.')
    parsed, seen, skipped = [], set(), 0
    for line, values in enumerate(raw[1:], 2):
        if line > 10002:
            raise ValueError('Maximum 10 000 lignes par import.')
        fields = {h: str(values[i]).strip() for i, h in enumerate(headers) if h and i < len(values)}
        if not any(fields.values()):
            skipped += 1
            continue
        code = fields.get('code', '').upper()
        name = fields.get('nom', '')
        if not code or not name or len(code) > 80 or len(name) > 200:
            raise ValueError(f'Ligne {line} : code et nom obligatoires (80 et 200 caractères maximum).')
        if code in seen:
            raise ValueError(f'Ligne {line} : code {code} présent plusieurs fois.')
        seen.add(code)
        fields['code'] = code
        if fields.get('nombre_agents', '') != '':
            try:
                n = Decimal(fields['nombre_agents'].replace(',', '.').replace(' ', ''))
            except InvalidOperation:
                raise ValueError(f'Ligne {line} : nombre d’agents invalide.')
            if not n.is_finite() or n != n.to_integral_value() or n < 0 or n > 10000:
                raise ValueError(f'Ligne {line} : effectif de 0 à 10 000 requis.')
            fields['nombre_agents'] = int(n)
        if fields.get('situation'):
            fields['situation'] = fields['situation'].upper()
            if fields['situation'] not in ('ACTIF', 'INACTIF'):
                raise ValueError(f'Ligne {line} : situation doit être ACTIF ou INACTIF.')
        parsed.append(fields)
    with conn() as c:
        added = updated = agents_changed = 0
        stamp = now_iso()
        for data in parsed:
            code = data['code']
            existing = c.execute('SELECT * FROM sites WHERE code=?', (code,)).fetchone()
            if existing and existing['archived_at']:
                raise ValueError(f'Site {code} archivé : restaurez-le manuellement avant import.')
            zone_id = None
            if data.get('zone'):
                zone = c.execute('SELECT id FROM zones WHERE name=?', (data['zone'],)).fetchone()
                if not zone:
                    zone_id = c.execute('INSERT INTO zones(name,created_at) VALUES(?,?)', (data['zone'], stamp)).lastrowid
                    log(c, 'CREATE', 'zone', zone_id, 'Création lors de l’import des sites')
                else:
                    zone_id = zone['id']
            if existing:
                updates = {'name': data['nom']}
                for col in ('quartier', 'responsable', 'client', 'situation', 'observations'):
                    if data.get(col):
                        updates[col] = data[col]
                if zone_id is not None:
                    updates['zone_id'] = zone_id
                if isinstance(data.get('nombre_agents'), int) and data['nombre_agents'] != existing['agent_count']:
                    updates.update(agent_count=data['nombre_agents'], agent_count_updated_at=stamp,
                                   agent_count_updated_by=current()['id'])
                    agents_changed += 1
                    log(c, 'EFFECTIF', 'site', existing['id'], json.dumps(
                        {'avant': existing['agent_count'], 'apres': data['nombre_agents'], 'source': 'import'}, ensure_ascii=False))
                c.execute(f'UPDATE sites SET {",".join(f"{x}=?" for x in updates)} WHERE id=?', [*updates.values(), existing['id']])
                updated += 1
            else:
                values = {'code': code, 'name': data['nom'], 'zone_id': zone_id, 'quartier': data.get('quartier', ''),
                          'responsable': data.get('responsable', ''), 'client': data.get('client', ''),
                          'situation': data.get('situation') or 'ACTIF', 'observations': data.get('observations', ''),
                          'created_at': stamp}
                if isinstance(data.get('nombre_agents'), int):
                    values.update(agent_count=data['nombre_agents'], agent_count_updated_by=current()['id'],
                                  agent_count_updated_at=stamp)
                    agents_changed += 1
                cursor = c.execute(f'INSERT INTO sites({",".join(values)}) VALUES({",".join("?" for _ in values)})',
                                   list(values.values()))
                log(c, 'CREATE', 'site', cursor.lastrowid, 'Import de sites')
                added += 1
        log(c, 'IMPORT', 'sites', 0, json.dumps({'ajoutes': added, 'actualises': updated, 'effectifs': agents_changed},
                                                ensure_ascii=False))
    return added, updated, agents_changed, skipped


@app.get('/sites/export')
@role_required(*MANAGERS)
def export_sites():
    fmt = request.args.get('format', 'xlsx')
    if fmt not in ('xlsx', 'csv'):
        abort(400, 'Format inconnu.')
    rows = site_export_rows()
    if fmt == 'xlsx':
        return Response(make_xlsx(SITE_COLUMNS, rows, 'Sites'), mimetype=XLSX_MIME,
                        headers={'Content-Disposition': 'attachment; filename=sites_effectifs_groupe_saba.xlsx',
                                 'Cache-Control': 'no-store'})
    out = io.StringIO()
    writer = csv.writer(out, delimiter=';')
    writer.writerow(SITE_COLUMNS)
    for row in rows:
        writer.writerow([csv_safe(x) for x in row])
    return Response('﻿' + out.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=sites_effectifs_groupe_saba.csv',
                             'Cache-Control': 'no-store'})


@app.get('/sites/modele-import')
@role_required('admin')
def site_import_model():
    return Response('﻿' + ';'.join(SITE_COLUMNS) + '\r\n', mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=modele_import_sites_saba.csv',
                             'Cache-Control': 'no-store'})


@app.route('/import', methods=['GET', 'POST'])
@role_required('admin')
def import_sites():
    if request.method == 'POST':
        f = request.files.get('file')
        if not f or not f.filename or not f.filename.lower().endswith(('.csv', '.xlsx')):
            flash('Veuillez sélectionner un fichier Excel (.xlsx) ou CSV (.csv).', 'danger')
        else:
            try:
                added, updated, agents, skipped = import_table(f.read(), f.filename)
                flash(f'Import réussi : {added} site(s) ajouté(s), {updated} site(s) mis à jour, {agents} effectif(s) '
                      f'modifié(s), {skipped} ligne(s) vide(s) ignorée(s).', 'success')
                return redirect(url_for('import_sites'))
            except (ValueError, UnicodeError, zipfile.BadZipFile, ET.ParseError, sqlite3.Error) as e:
                flash(f'Import refusé sans modification : {str(e)[:230]}', 'danger')
    return render_template('import.html')


# --------------------------------------------------------------------------- agents nominatifs

@app.route('/sites/<int:sid>/liste-agents')
@login_required
def site_agent_list(sid):
    site = one('SELECT s.*,z.name zone_name FROM sites s LEFT JOIN zones z ON z.id=s.zone_id WHERE s.id=?', (sid,))
    if not site or (site['archived_at'] and current()['role'] != 'admin'):
        abort(404)
    q = request.args.get('q', '').strip()[:200]
    size = request.args.get('size', 25, type=int)
    if size not in (25, 50, 100):
        size = 25
    args = (sid, f'%{q}%', f'%{q}%', f'%{q}%')
    where = ' FROM site_agents WHERE site_id=? AND (full_name LIKE ? OR matricule LIKE ? OR contact LIKE ?)'
    total = one('SELECT COUNT(*) n FROM site_agents WHERE site_id=?', (sid,))['n']
    filtered = one('SELECT COUNT(*) n' + where, args)['n']
    page, pages = page_args(filtered, size)
    agents = many('SELECT *' + where + ' ORDER BY full_name,matricule LIMIT ? OFFSET ?', args + (size, (page - 1) * size))
    return render_template('site_agents.html', site=site, agents=agents, total=total, filtered=filtered, page=page,
                           pages=pages, size=size, q=q,
                           targets=many('SELECT id,code,name FROM sites WHERE archived_at IS NULL ORDER BY name'),
                           can_edit=not site['archived_at'] and current()['role'] in MANAGERS)


@app.post('/sites/<int:sid>/liste-agents/modifier')
@role_required(*MANAGERS)
def site_agent_save(sid):
    action = request.form.get('action', 'add')
    aid = request.form.get('agent_id', type=int)
    try:
        with conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute('SELECT 1 FROM sites WHERE id=? AND archived_at IS NULL', (sid,)).fetchone():
                abort(404)
            old = c.execute('SELECT * FROM site_agents WHERE id=? AND site_id=?', (aid, sid)).fetchone() if aid else None
            if action != 'add' and not old:
                abort(404)
            if action == 'delete':
                c.execute('DELETE FROM site_agents WHERE id=?', (aid,))
                log(c, 'AGENT_DELETE', 'site', sid, json.dumps({'matricule': old['matricule']}, ensure_ascii=False))
            elif action == 'transfer':
                target = request.form.get('target', type=int)
                if not target or target == sid or not c.execute('SELECT 1 FROM sites WHERE id=? AND archived_at IS NULL', (target,)).fetchone():
                    abort(400, 'Site de destination invalide.')
                c.execute('UPDATE site_agents SET site_id=? WHERE id=?', (target, aid))
                log(c, 'AGENT_TRANSFER', 'site', sid, json.dumps({'matricule': old['matricule'], 'destination': target}, ensure_ascii=False))
            elif action in ('add', 'edit'):
                matricule = request.form.get('matricule', '').strip().upper()
                name = request.form.get('full_name', '').strip()
                contact = request.form.get('contact', '').strip()
                if not all((matricule, name, contact)) or len(matricule) > 80 or len(name) > 200 or len(contact) > 80:
                    abort(400, 'Renseignez correctement les trois champs.')
                if action == 'add':
                    c.execute('INSERT INTO site_agents(site_id,matricule,full_name,contact) VALUES(?,?,?,?)', (sid, matricule, name, contact))
                else:
                    c.execute('UPDATE site_agents SET matricule=?,full_name=?,contact=? WHERE id=?', (matricule, name, contact, aid))
                log(c, 'AGENT_' + action.upper(), 'site', sid, json.dumps({'matricule': matricule}, ensure_ascii=False))
            else:
                abort(400)
        flash('Liste des agents mise à jour.', 'success')
    except sqlite3.IntegrityError:
        flash('Ce matricule est déjà utilisé (sur ce site ou un autre).', 'danger')
    return redirect(url_for('site_agent_list', sid=sid))


@app.route('/sites/<int:sid>/agents-export')
@role_required(*MANAGERS)
def export_site_agents(sid):
    site = one('SELECT code FROM sites WHERE id=?', (sid,))
    if not site:
        abort(404)
    rows = many('SELECT matricule,full_name,contact FROM site_agents WHERE site_id=? ORDER BY full_name', (sid,))
    filename = re.sub(r'[^A-Za-z0-9_-]', '_', site['code'])
    return Response(make_xlsx(['Matricule', 'Nom et prénom', 'Contact'], [list(r) for r in rows], 'Agents'), mimetype=XLSX_MIME,
                    headers={'Content-Disposition': f'attachment; filename=agents_site_{filename}.xlsx', 'Cache-Control': 'no-store'})


@app.post('/sites/<int:sid>/agents-import')
@role_required(*MANAGERS)
def import_site_agents(sid):
    f = request.files.get('file')
    try:
        if not f or not f.filename.lower().endswith('.xlsx'):
            raise ValueError('Choisissez un fichier Excel .xlsx.')
        raw = parse_xlsx_rows(f.read())
        header = [unicodedata.normalize('NFKD', str(x)).encode('ascii', 'ignore').decode().strip().lower() for x in (raw[0] if raw else [])]
        if header[:3] != ['matricule', 'nom et prenom', 'contact']:
            raise ValueError('Colonnes requises : Matricule, Nom et prénom, Contact.')
        records, seen = [], set()
        for i, r in enumerate(raw[1:], 2):
            r = (list(r) + ['', '', ''])[:max(3, len(r))]
            if not any(str(x).strip() for x in r):
                continue
            if any(str(x).strip() for x in r[3:]):
                raise ValueError(f'Ligne {i} : trois colonnes seulement.')
            m, n, t = [str(x).strip() for x in r[:3]]
            if not all((m, n, t)) or len(m) > 80 or len(n) > 200 or len(t) > 80:
                raise ValueError(f'Ligne {i} incomplète ou trop longue.')
            if m.upper() in seen:
                raise ValueError(f'Ligne {i} : matricule {m} en double dans le fichier.')
            seen.add(m.upper())
            records.append((sid, m.upper(), n, t))
        if not records or len(records) > 10000:
            raise ValueError('Import de 1 à 10 000 agents.')
        with conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute('SELECT id FROM sites WHERE id=? AND archived_at IS NULL', (sid,)).fetchone():
                abort(404)
            ph = ','.join('?' for _ in records)
            dup = c.execute(f'SELECT matricule FROM site_agents WHERE matricule IN ({ph}) LIMIT 5', [r[1] for r in records]).fetchall()
            if dup:
                raise ValueError('Matricule(s) déjà enregistré(s) : ' + ', '.join(d['matricule'] for d in dup))
            c.executemany('INSERT INTO site_agents(site_id,matricule,full_name,contact) VALUES(?,?,?,?)', records)
            log(c, 'AGENT_IMPORT', 'site', sid, str(len(records)))
        flash(f'{len(records)} agents importés.', 'success')
    except (ValueError, sqlite3.Error, zipfile.BadZipFile, ET.ParseError) as e:
        flash('Import annulé sans modification : ' + str(e)[:200], 'danger')
    return redirect(url_for('site_agent_list', sid=sid))


@app.route('/agents/export')
@role_required(*MANAGERS)
def export_named_agents():
    rows = many('''SELECT s.code,s.name,a.matricule,a.full_name,a.contact FROM site_agents a JOIN sites s ON s.id=a.site_id
                   WHERE s.archived_at IS NULL ORDER BY s.code,a.full_name''')
    return Response(make_xlsx(['Code site', 'Site', 'Matricule', 'Nom et prénom', 'Contact'], [list(r) for r in rows], 'Agents'),
                    mimetype=XLSX_MIME, headers={'Content-Disposition': 'attachment; filename=agents_par_site.xlsx',
                                                 'Cache-Control': 'no-store'})



# --------------------------------------------------------------------------- couverture des sites et relances

PERIOD_TYPES = {'jour': 'Journalier', 'mois': 'Mensuel', 'annee': 'Annuel'}
COVERAGE_MODES = {'declarees': 'Visites effectuées (hors rejetées)', 'validees': 'Visites validées uniquement'}
RELANCERS = ('admin', *APPROVERS)


def coverage_period(args):
    """Période demandée (jour, mois ou année) avec les liens « précédent / suivant »."""
    import calendar
    today = date.today()
    ptype = args.get('periode', 'mois')
    if ptype not in PERIOD_TYPES:
        ptype = 'mois'
    if ptype == 'jour':
        try:
            d = date.fromisoformat(args.get('jour') or today.isoformat())
        except ValueError:
            d = today
        return {'type': 'jour', 'start': d.isoformat(), 'end': d.isoformat(), 'label': format_dt(d.isoformat()),
                'value': d.isoformat(), 'prev': {'jour': (d - timedelta(days=1)).isoformat()},
                'next': {'jour': (d + timedelta(days=1)).isoformat()}}
    if ptype == 'annee':
        y = str(args.get('annee', ''))
        y = int(y) if y.isdigit() and 2000 <= int(y) <= 2100 else today.year
        return {'type': 'annee', 'start': f'{y}-01-01', 'end': f'{y}-12-31', 'label': f'Année {y}', 'value': y,
                'prev': {'annee': y - 1}, 'next': {'annee': y + 1}}
    m = re.fullmatch(r'(\d{4})-(\d{2})', args.get('mois', '') or '')
    y, mo = (int(m.group(1)), int(m.group(2))) if m and 1 <= int(m.group(2)) <= 12 else (today.year, today.month)
    last = calendar.monthrange(y, mo)[1]
    prev_m = (y - 1, 12) if mo == 1 else (y, mo - 1)
    next_m = (y + 1, 1) if mo == 12 else (y, mo + 1)
    return {'type': 'mois', 'start': f'{y}-{mo:02d}-01', 'end': f'{y}-{mo:02d}-{last:02d}', 'label': f'{MONTHS[mo - 1]} {y}',
            'value': f'{y}-{mo:02d}', 'prev': {'mois': f'{prev_m[0]}-{prev_m[1]:02d}'},
            'next': {'mois': f'{next_m[0]}-{next_m[1]:02d}'}}


def coverage_zone_scope(me):
    """Zones visibles : toutes, sauf pour un contrôleur (uniquement les zones dont il est responsable)."""
    if me['role'] == 'controleur':
        return [r['id'] for r in many('SELECT id FROM zones WHERE responsable_user_id=?', (me['id'],))]
    return None


def coverage_data(period, zone_id, mode, scope):
    cond = "v.effected=1 AND " + ("v.status='VALIDÉE'" if mode == 'validees' else "v.status<>'REJETÉE'")
    where, params = ["s.archived_at IS NULL", "s.situation='ACTIF'", "substr(s.created_at,1,10)<=?"], [period['end']]
    if zone_id == 0:
        where.append('s.zone_id IS NULL')
    elif zone_id:
        where.append('s.zone_id=?'); params.append(zone_id)
    if scope is not None:
        if not scope:
            return [], {}
        where.append(f"s.zone_id IN ({','.join('?' for _ in scope)})"); params.extend(scope)
    rng = (period['start'], period['end'])
    in_period = f"FROM visits v WHERE v.site_id=s.id AND {cond} AND v.visit_date BETWEEN ? AND ?"
    rows = many(f"""SELECT s.id,s.code,s.name,s.quartier,s.agent_count,s.zone_id,z.name zone_name,
                       z.responsable,z.responsable_user_id,u.username resp_user,u.active resp_active,
                       (SELECT COUNT(*) {in_period}) nb,
                       (SELECT MAX(v.visit_date) {in_period}) last_in,
                       (SELECT v.controleur {in_period} ORDER BY v.visit_date DESC,v.id DESC LIMIT 1) last_ctl,
                       (SELECT v.status {in_period} ORDER BY v.visit_date DESC,v.id DESC LIMIT 1) last_status,
                       (SELECT MAX(v.visit_date) FROM visits v WHERE v.site_id=s.id AND v.effected=1
                          AND v.status='VALIDÉE') last_valid_ever
                    FROM sites s LEFT JOIN zones z ON z.id=s.zone_id LEFT JOIN users u ON u.id=z.responsable_user_id
                    WHERE {' AND '.join(where)} ORDER BY z.name IS NULL, z.name, s.code""", rng * 4 + tuple(params))
    months = {}
    if period['type'] == 'annee' and rows:
        ids = [r['id'] for r in rows]
        for r in many(f"""SELECT v.site_id, CAST(substr(v.visit_date,6,2) AS INTEGER) m, COUNT(*) n FROM visits v
                          WHERE {cond} AND v.visit_date BETWEEN ? AND ? AND v.site_id IN ({','.join('?' for _ in ids)})
                          GROUP BY v.site_id, m""", rng + tuple(ids)):
            months.setdefault(r['site_id'], {})[r['m']] = r['n']
    return rows, months


def group_coverage(rows, period):
    zones = {}
    for r in rows:
        key = r['zone_id'] or 0
        z = zones.setdefault(key, {'id': key, 'name': r['zone_name'] or 'Sans zone', 'responsable': r['responsable'] or '',
                                   'resp_user': r['resp_user'] if r['resp_active'] else None,
                                   'sites': [], 'visited': 0, 'missing': 0, 'relances': None})
        z['sites'].append(r)
        z['visited' if r['nb'] else 'missing'] += 1
    for z in zones.values():
        z['total'] = len(z['sites'])
        z['rate'] = round(100 * z['visited'] / z['total']) if z['total'] else 0
        z['sites'].sort(key=lambda r: (bool(r['nb']), r['code']))
    ids = [k for k in zones if k]
    if ids:
        for r in many(f"""SELECT r.zone_id, COUNT(*) n, MAX(r.created_at) last, SUM(r.done_at IS NOT NULL) done
                          FROM relances r WHERE r.period_type=? AND r.period_start=?
                          AND r.zone_id IN ({','.join('?' for _ in ids)}) GROUP BY r.zone_id""",
                      (period['type'], period['start'], *ids)):
            zones[r['zone_id']]['relances'] = dict(r)
    return sorted(zones.values(), key=lambda z: (z['id'] == 0, z['name']))


@app.route('/couverture')
@login_required
def coverage():
    me = current()
    period = coverage_period(request.args)
    mode = request.args.get('mode', 'declarees')
    if mode not in COVERAGE_MODES:
        mode = 'declarees'
    etat = request.args.get('etat', '')
    if etat not in ('', 'visites', 'non_visites'):
        etat = ''
    zone_arg = request.args.get('zone', '')
    zone_id = 0 if zone_arg == '0' else (int(zone_arg) if zone_arg.isdigit() else None)
    scope = coverage_zone_scope(me)
    rows, months = coverage_data(period, zone_id, mode, scope)
    if request.args.get('export') == 'xlsx':
        headers = ['Zone', 'Responsable', 'Compte responsable', 'Code site', 'Site', 'Quartier', 'Effectif', 'État',
                   'Nombre de visites', 'Dernière visite (période)', 'Contrôleur', 'Statut',
                   'Dernière visite validée (toutes dates)']
        if period['type'] == 'annee':
            headers += MONTHS_SHORT
        table = []
        for r in rows:
            if (etat == 'visites' and not r['nb']) or (etat == 'non_visites' and r['nb']):
                continue
            line = [r['zone_name'] or 'Sans zone', r['responsable'] or '', r['resp_user'] or '', r['code'], r['name'],
                    r['quartier'] or '', r['agent_count'] if r['agent_count'] is not None else '',
                    'Visité' if r['nb'] else 'NON VISITÉ', r['nb'], format_dt(r['last_in']) if r['last_in'] else '',
                    r['last_ctl'] or '', r['last_status'] or '',
                    format_dt(r['last_valid_ever']) if r['last_valid_ever'] else 'Jamais']
            if period['type'] == 'annee':
                line += [months.get(r['id'], {}).get(m, 0) for m in range(1, 13)]
            table.append(line)
        name = f"couverture_sites_{period['type']}_{period['start']}"
        return Response(make_xlsx(headers, table, 'Couverture'), mimetype=XLSX_MIME,
                        headers={'Content-Disposition': f'attachment; filename={name}.xlsx', 'Cache-Control': 'no-store'})
    zones = group_coverage(rows, period)
    totals = {'total': len(rows), 'visited': sum(1 for r in rows if r['nb'])}
    totals['missing'] = totals['total'] - totals['visited']
    totals['rate'] = round(100 * totals['visited'] / totals['total']) if totals['total'] else 0
    zone_choices = [z for z in all_zones() if scope is None or z['id'] in scope]
    base_args = {'periode': period['type'], 'mode': mode, 'etat': etat, 'zone': zone_arg}
    return render_template('coverage.html', period=period, zones=zones, totals=totals, months=months, mode=mode,
                           etat=etat, zone_arg=zone_arg, zone_choices=zone_choices, modes=COVERAGE_MODES,
                           period_types=PERIOD_TYPES, base_args=base_args, month_names=MONTHS, month_short=MONTHS_SHORT,
                           can_relance=me['role'] in RELANCERS, scope_empty=(scope is not None and not scope))


@app.post('/couverture/relancer')
@role_required(*RELANCERS)
def coverage_relance():
    period = coverage_period(request.form)
    mode = request.form.get('mode', 'declarees')
    if mode not in COVERAGE_MODES:
        mode = 'declarees'
    back = url_for('coverage', periode=period['type'], mode=mode, zone=request.form.get('back_zone', ''),
                   etat=request.form.get('back_etat', ''), **{period['type']: period['value']})
    zid = request.form.get('zone_id', type=int)
    zone = one("""SELECT z.*,u.username resp_user FROM zones z
                  LEFT JOIN users u ON u.id=z.responsable_user_id AND u.active=1 WHERE z.id=?""", (zid,)) if zid else None
    if not zone:
        abort(400, 'Zone invalide.')
    if not zone['resp_user']:
        flash(f'La zone « {zone["name"]} » n’a pas de compte responsable actif. Modifiez la zone pour en désigner un.', 'danger')
        return redirect(back)
    wanted = {int(x) for x in request.form.getlist('site_ids') if x.isdigit()}
    message = request.form.get('message', '').strip()[:2000]
    rows, _ = coverage_data(period, zid, mode, None)
    missing = [r for r in rows if not r['nb'] and r['id'] in wanted]   # contrôle côté serveur
    if not missing:
        flash('Cochez au moins un site non visité sur la période.', 'danger')
        return redirect(back)
    with conn() as c:
        cur = c.execute("""INSERT INTO relances(zone_id,period_type,period_label,period_start,period_end,site_ids,site_list,
                           message,sent_by,sent_to,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                        (zid, period['type'], period['label'], period['start'], period['end'],
                         json.dumps([r['id'] for r in missing]),
                         '\n'.join(f"{r['code']} · {r['name']}" for r in missing), message,
                         current()['id'], zone['responsable_user_id'], now_iso()))
        log(c, 'RELANCE', 'zone', zid, json.dumps({'relance': cur.lastrowid, 'periode': period['label'],
                                                   'sites': len(missing), 'destinataire': zone['resp_user']},
                                                  ensure_ascii=False))
    flash(f'Relance envoyée à {zone["resp_user"]} pour {len(missing)} site(s) non visité(s) · {period["label"]}.', 'success')
    return redirect(back)


def relance_progress(r):
    """Sites de la relance visités depuis son envoi (visite effectuée, non rejetée)."""
    ids = json.loads(r['site_ids'] or '[]')
    if not ids:
        return 0, 0
    done = one(f"""SELECT COUNT(DISTINCT site_id) n FROM visits WHERE site_id IN ({','.join('?' for _ in ids)})
                   AND effected=1 AND status<>'REJETÉE' AND visit_date>=?""", (*ids, r['created_at'][:10]))['n']
    return done, len(ids)


@app.route('/relances')
@login_required
def relances_page():
    me = current()
    statut = request.args.get('statut', '')
    if statut not in ('', 'ouvertes', 'traitees'):
        statut = ''
    flt = {'ouvertes': ' AND r.done_at IS NULL', 'traitees': ' AND r.done_at IS NOT NULL'}.get(statut, '')
    q = """SELECT r.*,z.name zone_name,s.username sender,t.username recipient FROM relances r
           LEFT JOIN zones z ON z.id=r.zone_id LEFT JOIN users s ON s.id=r.sent_by LEFT JOIN users t ON t.id=r.sent_to"""
    received = many(q + ' WHERE r.sent_to=?' + flt + ' ORDER BY r.done_at IS NOT NULL, r.id DESC LIMIT 200', (me['id'],))
    sent = many(q + ' WHERE 1=1' + flt + ' ORDER BY r.id DESC LIMIT 200') if me['role'] in RELANCERS else []
    with conn() as c:
        c.execute('UPDATE relances SET read_at=? WHERE sent_to=? AND read_at IS NULL', (now_iso(), me['id']))
    received = [dict(r, progress=relance_progress(r)) for r in received]
    sent = [dict(r, progress=relance_progress(r)) for r in sent]
    return render_template('relances.html', received=received, sent=sent, statut=statut,
                           can_relance=me['role'] in RELANCERS)


@app.post('/relances/<int:rid>/traiter')
@login_required
def relance_done(rid):
    me = current()
    r = one('SELECT * FROM relances WHERE id=?', (rid,))
    if not r:
        abort(404)
    if r['sent_to'] != me['id'] and me['role'] not in RELANCERS:
        abort(403)
    if r['done_at']:
        flash('Relance déjà traitée.', 'danger')
        return redirect(url_for('relances_page'))
    note = request.form.get('note', '').strip()[:1000]
    with conn() as c:
        c.execute('UPDATE relances SET done_at=?,done_note=?,read_at=COALESCE(read_at,?) WHERE id=? AND done_at IS NULL',
                  (now_iso(), note, now_iso(), rid))
        log(c, 'RELANCE_TRAITEE', 'zone', r['zone_id'], json.dumps({'relance': rid, 'note': note}, ensure_ascii=False))
    flash('Relance marquée comme traitée.', 'success')
    return redirect(url_for('relances_page'))


def open_relances(uid):
    return one('SELECT COUNT(*) n FROM relances WHERE sent_to=? AND done_at IS NULL', (uid,))['n']


@app.route('/health')
def health():
    try:
        one('SELECT 1')
    except sqlite3.Error:
        return {'status': 'erreur base de données'}, 503
    return {'status': 'ok', 'version': APP_VERSION}


init_db()
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')), debug=False)
