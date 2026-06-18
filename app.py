import os
import json
import sqlite3
import secrets
import hashlib
import bcrypt
import jwt
from datetime import datetime, timedelta
from functools import wraps
from time import time
from collections import defaultdict
from flask import Flask, request, jsonify, make_response
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from dotenv import load_dotenv
import pywebpush

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', secrets.token_hex(32))
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

CORS(app, origins=['*'])
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='eventlet')

DB_PATH = os.getenv('DATABASE_URL', 'ghostfangs.db')

VAPID_PRIVATE_KEY = os.getenv('VAPID_PRIVATE_KEY')
VAPID_PUBLIC_KEY = os.getenv('VAPID_PUBLIC_KEY')

if not VAPID_PRIVATE_KEY or not VAPID_PUBLIC_KEY:
    from pywebpush import generate_vapid_keys
    vapid_private, vapid_public = generate_vapid_keys()
    VAPID_PRIVATE_KEY = vapid_private
    VAPID_PUBLIC_KEY = vapid_public
    print("⚠️ Generated new VAPID keys. Save these in .env:")
    print(f"VAPID_PRIVATE_KEY={vapid_private}")
    print(f"VAPID_PUBLIC_KEY={vapid_public}")

def get_db():
    if DB_PATH.startswith('postgresql://'):
        import psycopg2
        conn = psycopg2.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        return conn
    else:
        return sqlite3.connect(DB_PATH)

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        website TEXT,
        plan TEXT DEFAULT 'free',
        pin_hash TEXT,
        pin_salt TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login_ip TEXT,
        last_login_time TIMESTAMP
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        key_hash TEXT UNIQUE NOT NULL,
        key_prefix TEXT,
        plan TEXT DEFAULT 'free',
        status TEXT DEFAULT 'active',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_used TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        challenge TEXT UNIQUE NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        expires_at TIMESTAMP,
        ip_address TEXT,
        user_agent TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS push_subscriptions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        endpoint TEXT UNIQUE NOT NULL,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS usage_logs (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        api_key_id TEXT,
        endpoint TEXT,
        status_code INTEGER,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )''')
    conn.commit()
    conn.close()

init_db()

rate_limits = defaultdict(list)

def check_rate_limit(key, max_requests=10, window_seconds=60):
    now = time()
    window_start = now - window_seconds
    rate_limits[key] = [t for t in rate_limits[key] if t > window_start]
    if len(rate_limits[key]) >= max_requests:
        return True, int(window_start + window_seconds - now) + 1
    rate_limits[key].append(now)
    return False, 0

def hash_pin(pin):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(pin.encode(), salt).decode(), salt.decode()

def verify_pin(pin, hashed_pin):
    return bcrypt.checkpw(pin.encode(), hashed_pin.encode())

def generate_api_key(user_id):
    raw_key = f"gf_live_{secrets.token_hex(24)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    key_id = secrets.token_hex(8)
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO api_keys (id, user_id, key_hash, key_prefix, created_at)
                 VALUES (?, ?, ?, ?, ?)''',
              (key_id, user_id, key_hash, raw_key[:8], datetime.now()))
    conn.commit()
    conn.close()
    return raw_key

def validate_api_key(raw_key):
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    conn = get_db()
    c = conn.cursor()
    result = c.execute('''SELECT user_id, plan FROM api_keys 
                         WHERE key_hash = ? AND status = 'active' ''', 
                       (key_hash,)).fetchone()
    conn.close()
    if result:
        return {'user_id': result[0], 'plan': result[1]}
    return None

def generate_jwt(user_id):
    return jwt.encode({
        'user_id': user_id,
        'exp': datetime.utcnow() + timedelta(hours=1)
    }, app.config['SECRET_KEY'], algorithm='HS256')

def verify_jwt(token):
    try:
        data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return data['user_id']
    except:
        return None

def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        if not api_key:
            return jsonify({'error': 'API key required'}), 401
        key_info = validate_api_key(api_key)
        if not key_info:
            return jsonify({'error': 'Invalid API key'}), 401
        request.key_info = key_info
        return f(*args, **kwargs)
    return decorated

def send_web_push(subscription, title, body, data=None):
    try:
        webpush = pywebpush.WebPusher(subscription)
        payload = {"title": title, "body": body, "data": data or {}}
        response = webpush.send(
            data=json.dumps(payload),
            vapid_private_key=VAPID_PRIVATE_KEY,
            vapid_claims={"sub": "mailto:admin@ghostfangs.com"},
            ttl=60,
            timeout=10
        )
        return response
    except Exception as e:
        print(f"Push error: {e}")
        return None

def get_user_subscriptions(email):
    conn = get_db()
    c = conn.cursor()
    results = c.execute('''SELECT endpoint, p256dh, auth FROM push_subscriptions 
                          WHERE email = ?''', (email,)).fetchall()
    conn.close()
    subscriptions = []
    for row in results:
        subscriptions.append({
            'endpoint': row[0],
            'keys': {'p256dh': row[1], 'auth': row[2]}
        })
    return subscriptions

@app.route('/', methods=['GET'])
def home():
    return jsonify({
        'service': 'GhostFangs API',
        'version': '2.0.0',
        'status': 'operational'
    })

@app.route('/api/vapid/public', methods=['GET'])
def get_vapid_public_key():
    return jsonify({'public_key': VAPID_PUBLIC_KEY})

@app.route('/api/push/subscribe', methods=['POST'])
@require_api_key
def subscribe_push():
    data = request.json
    email = data.get('email')
    subscription = data.get('subscription')
    if not email or not subscription:
        return jsonify({'error': 'Email and subscription required'}), 400
    endpoint = subscription.get('endpoint')
    p256dh = subscription.get('keys', {}).get('p256dh')
    auth = subscription.get('keys', {}).get('auth')
    if not endpoint or not p256dh or not auth:
        return jsonify({'error': 'Invalid subscription'}), 400
    conn = get_db()
    c = conn.cursor()
    user = c.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
    if not user:
        user_id = secrets.token_hex(16)
        c.execute('''INSERT INTO users (id, email, created_at)
                     VALUES (?, ?, ?)''',
                  (user_id, email, datetime.now()))
        user = (user_id,)
    sub_id = secrets.token_hex(8)
    c.execute('''DELETE FROM push_subscriptions WHERE endpoint = ?''', (endpoint,))
    c.execute('''INSERT INTO push_subscriptions (id, user_id, email, endpoint, p256dh, auth, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)''',
              (sub_id, user[0], email, endpoint, p256dh, auth, datetime.now()))
    conn.commit()
    conn.close()
    return jsonify({'status': 'success', 'message': 'Subscribed to push notifications'})

@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    email = data.get('email')
    password = data.get('password')
    website = data.get('website')
    plan = data.get('plan', 'free_trial')
    if not email or not password or not website:
        return jsonify({'error': 'All fields required'}), 400
    if '@' not in email:
        return jsonify({'error': 'Invalid email'}), 400
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    user_id = secrets.token_hex(16)
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute('''INSERT INTO users (id, email, website, plan, created_at)
                     VALUES (?, ?, ?, ?, ?)''',
                  (user_id, email, website, plan, datetime.now()))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': 'Email already registered'}), 400
    api_key = generate_api_key(user_id)
    conn.close()
    return jsonify({
        'status': 'success',
        'api_key': api_key,
        'user_id': user_id,
        'plan': plan,
        'message': 'Account created! Save your API key now.'
    })

@app.route('/api/dashboard', methods=['GET'])
@require_api_key
def dashboard():
    user_id = request.key_info['user_id']
    conn = get_db()
    c = conn.cursor()
    user = c.execute('SELECT email, website, plan, created_at FROM users WHERE id = ?', 
                     (user_id,)).fetchone()
    keys = c.execute('''SELECT key_prefix, status, created_at, last_used 
                        FROM api_keys WHERE user_id = ? AND status = 'active'
                        ORDER BY created_at DESC''', (user_id,)).fetchall()
    usage = c.execute('''SELECT COUNT(*) FROM usage_logs 
                         WHERE user_id = ? 
                         AND strftime('%Y-%m', timestamp) = strftime('%Y-%m', 'now')''',
                      (user_id,)).fetchone()[0]
    conn.close()
    return jsonify({
        'user': {
            'email': user[0],
            'website': user[1],
            'plan': user[2],
            'joined': user[3]
        },
        'api_keys': [{
            'prefix': k[0],
            'status': k[1],
            'created': k[2],
            'last_used': k[3]
        } for k in keys],
        'usage': {
            'current': usage,
            'limit': 'Unlimited' if user[2] == 'free_trial' else 10000,
            'plan': user[2]
        },
        'trial_days_remaining': 30 - (datetime.now() - datetime.strptime(user[3], '%Y-%m-%d %H:%M:%S.%f')).days
    })

@app.route('/api/regenerate', methods=['POST'])
@require_api_key
def regenerate_key():
    user_id = request.key_info['user_id']
    conn = get_db()
    c = conn.cursor()
    c.execute('UPDATE api_keys SET status = "revoked" WHERE user_id = ? AND status = "active"', 
              (user_id,))
    new_key = generate_api_key(user_id)
    conn.commit()
    conn.close()
    return jsonify({
        'status': 'success',
        'api_key': new_key,
        'message': 'API key regenerated successfully. Old keys revoked.'
    })

@app.route('/api/auth/request', methods=['POST'])
@require_api_key
def request_login():
    data = request.json
    email = data.get('email')
    if not email:
        return jsonify({'error': 'Email required'}), 400
    ip = request.remote_addr
    limited, retry_after = check_rate_limit(f"ip_{ip}", max_requests=10, window_seconds=60)
    if limited:
        return jsonify({'error': 'Too many requests', 'retry_after': retry_after}), 429
    limited, retry_after = check_rate_limit(f"email_{email}", max_requests=5, window_seconds=60)
    if limited:
        return jsonify({'error': 'Too many requests for this email', 'retry_after': retry_after}), 429
    challenge = secrets.token_hex(32)
    conn = get_db()
    c = conn.cursor()
    user = c.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
    if not user:
        user_id = secrets.token_hex(16)
        c.execute('''INSERT INTO users (id, email, created_at)
                     VALUES (?, ?, ?)''',
                  (user_id, email, datetime.now()))
        user = (user_id,)
    session_id = secrets.token_hex(8)
    expires_at = datetime.now() + timedelta(seconds=30)
    c.execute('''INSERT INTO sessions (id, user_id, challenge, status, expires_at, ip_address, user_agent)
                 VALUES (?, ?, ?, 'pending', ?, ?, ?)''',
              (session_id, user[0], challenge, expires_at, 
               request.remote_addr, request.headers.get('User-Agent', '')))
    conn.commit()
    conn.close()
    subscriptions = get_user_subscriptions(email)
    if subscriptions:
        for sub in subscriptions:
            send_web_push(
                sub,
                "GhostFangs Login Request",
                f"Approve login for {email}?",
                {"challenge": challenge, "email": email}
            )
    log_usage(user[0], None, '/api/auth/request', 200)
    return jsonify({
        'status': 'pending',
        'challenge': challenge,
        'expires_in': 30,
        'message': 'Check your browser for push notification'
    })

@app.route('/api/auth/approve', methods=['POST'])
def approve_login():
    data = request.json
    challenge = data.get('challenge')
    pin = data.get('pin')
    email = data.get('email')
    if not challenge:
        return jsonify({'error': 'Challenge required'}), 400
    conn = get_db()
    c = conn.cursor()
    session = c.execute('''SELECT user_id, status, expires_at 
                          FROM sessions 
                          WHERE challenge = ? AND status = 'pending' ''',
                        (challenge,)).fetchone()
    if not session:
        conn.close()
        return jsonify({'error': 'Invalid or expired challenge'}), 401
    user_id, status, expires_at = session
    if datetime.now() > datetime.strptime(expires_at, '%Y-%m-%d %H:%M:%S.%f'):
        c.execute('UPDATE sessions SET status = "expired" WHERE challenge = ?', (challenge,))
        conn.commit()
        conn.close()
        return jsonify({'error': 'Challenge expired'}), 401
    if pin:
        user = c.execute('SELECT pin_hash FROM users WHERE id = ?', (user_id,)).fetchone()
        if not user or not verify_pin(pin, user[0]):
            conn.close()
            return jsonify({'error': 'Invalid PIN'}), 401
    c.execute('''UPDATE sessions SET status = "approved" WHERE challenge = ?''',
              (challenge,))
    c.execute('''UPDATE users 
                 SET last_login_ip = ?, last_login_time = ?
                 WHERE id = ?''',
              (request.remote_addr, datetime.now(), user_id))
    conn.commit()
    conn.close()
    token = generate_jwt(user_id)
    response = make_response(jsonify({
        'status': 'approved',
        'message': 'Login approved successfully'
    }))
    response.set_cookie(
        'ghostfangs_token',
        value=token,
        httponly=True,
        secure=True,
        samesite='Lax',
        max_age=3600
    )
    return response

@app.route('/api/auth/status/<challenge>', methods=['GET'])
@require_api_key
def check_status(challenge):
    conn = get_db()
    c = conn.cursor()
    session = c.execute('''SELECT status, expires_at FROM sessions 
                          WHERE challenge = ?''', (challenge,)).fetchone()
    conn.close()
    if not session:
        return jsonify({'status': 'error', 'message': 'Invalid challenge'}), 404
    status, expires_at = session
    if datetime.now() > datetime.strptime(expires_at, '%Y-%m-%d %H:%M:%S.%f'):
        return jsonify({'status': 'expired', 'message': 'Request expired'})
    return jsonify({'status': status})

@app.route('/api/auth/verify', methods=['POST'])
def verify_token():
    token = request.cookies.get('ghostfangs_token')
    if not token:
        return jsonify({'valid': False, 'error': 'No token'}), 401
    user_id = verify_jwt(token)
    if not user_id:
        return jsonify({'valid': False, 'error': 'Invalid token'}), 401
    conn = get_db()
    c = conn.cursor()
    user = c.execute('SELECT id, email FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    if not user:
        return jsonify({'valid': False, 'error': 'User not found'}), 401
    return jsonify({
        'valid': True,
        'user_id': user[0],
        'email': user[1]
    })

@app.route('/api/set_pin', methods=['POST'])
@require_api_key
def set_pin():
    data = request.json
    email = data.get('email')
    pin = data.get('pin')
    if not email or not pin or len(pin) != 4 or not pin.isdigit():
        return jsonify({'error': 'Valid 4-digit PIN required'}), 400
    conn = get_db()
    c = conn.cursor()
    user = c.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
    if not user:
        conn.close()
        return jsonify({'error': 'User not found'}), 404
    pin_hash, pin_salt = hash_pin(pin)
    c.execute('UPDATE users SET pin_hash = ?, pin_salt = ? WHERE id = ?',
              (pin_hash, pin_salt, user[0]))
    conn.commit()
    conn.close()
    return jsonify({
        'status': 'success',
        'message': 'PIN set successfully'
    })

def log_usage(user_id, api_key_id, endpoint, status_code):
    conn = get_db()
    c = conn.cursor()
    c.execute('''INSERT INTO usage_logs (id, user_id, api_key_id, endpoint, status_code, timestamp)
                 VALUES (?, ?, ?, ?, ?, ?)''',
              (secrets.token_hex(8), user_id, api_key_id, endpoint, status_code, datetime.now()))
    conn.commit()
    conn.close()

@socketio.on('connect')
def handle_connect():
    print(f'Client connected: {request.sid}')

@socketio.on('join_login')
def handle_join_login(data):
    challenge = data.get('challenge')
    if challenge:
        from flask_socketio import join_room
        join_room(challenge)
        def check_approval():
            import time
            conn = get_db()
            c = conn.cursor()
            while True:
                session = c.execute('''SELECT status FROM sessions 
                                      WHERE challenge = ?''', 
                                    (challenge,)).fetchone()
                if not session:
                    break
                status = session[0]
                if status == 'approved':
                    emit('login_approved', {'status': 'approved'}, room=challenge)
                    break
                elif status == 'expired':
                    emit('login_expired', {'status': 'expired'}, room=challenge)
                    break
                time.sleep(0.3)
            conn.close()
        import threading
        threading.Thread(target=check_approval).start()

@socketio.on('disconnect')
def handle_disconnect():
    print(f'Client disconnected: {request.sid}')

@app.errorhandler(Exception)
def handle_error(error):
    ref_id = secrets.token_hex(8)
    app.logger.error(f"Error {ref_id}: {error}")
    return jsonify({
        'error': 'An unexpected error occurred',
        'reference': ref_id
    }), 500

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port, debug=False)