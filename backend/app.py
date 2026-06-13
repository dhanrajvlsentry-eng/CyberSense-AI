from flask import Flask, request, jsonify, session
from flask_cors import CORS
import sqlite3
import os
import datetime
import hashlib
import random
import secrets
from services.nlp_engine import predict_attack_with_confidence

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
CORS(app, supports_credentials=True)

DB_PATH = os.path.join(os.path.dirname(__file__), 'database', 'cybersense.db')

# ============================================================================
# AUTH TOKEN STORE (simple in-memory for demo)
# ============================================================================
active_tokens = {}  # token -> user_id

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password):
    salt = "cybersense_salt_2026"
    return hashlib.sha256(f"{salt}{password}".encode()).hexdigest()

def get_user_from_token():
    """Extract user from Authorization header."""
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Bearer '):
        token = auth_header.split(' ')[1]
        return active_tokens.get(token)
    return None

def login_required(f):
    """Decorator to require authentication."""
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        user_id = get_user_from_token()
        if not user_id:
            return jsonify({'error': 'Authentication required. Please login.'}), 401
        request.user_id = user_id
        return f(*args, **kwargs)
    return decorated

# ============================================================================
# AUTH ENDPOINTS
# ============================================================================

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({'error': 'Username and password required'}), 400
    
    username = data['username']
    password_hash = hash_password(data['password'])
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Users WHERE Username = ? AND Password_Hash = ?", (username, password_hash))
    user = cursor.fetchone()
    conn.close()
    
    if user:
        token = secrets.token_hex(32)
        active_tokens[token] = user['User_ID']
        return jsonify({
            'token': token,
            'username': user['Username'],
            'user_id': user['User_ID'],
            'message': 'Login successful'
        })
    else:
        return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({'error': 'Username and password required'}), 400
    
    username = data['username']
    password = data['password']
    
    if len(username) < 3:
        return jsonify({'error': 'Username must be at least 3 characters'}), 400
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    
    password_hash = hash_password(password)
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO Users (Username, Password_Hash) VALUES (?, ?)", (username, password_hash))
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        
        token = secrets.token_hex(32)
        active_tokens[token] = user_id
        return jsonify({
            'token': token,
            'username': username,
            'user_id': user_id,
            'message': 'Registration successful'
        }), 201
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'error': 'Username already exists'}), 409

@app.route('/logout', methods=['POST'])
def logout():
    auth_header = request.headers.get('Authorization', '')
    if auth_header.startswith('Bearer '):
        token = auth_header.split(' ')[1]
        active_tokens.pop(token, None)
    return jsonify({'message': 'Logged out successfully'})

# ============================================================================
# CONVERSATIONAL AI RESPONSE GENERATOR
# ============================================================================

def generate_conversational_response(prediction_data, db_info, user_query):
    """Generate a natural-language conversational response like a security analyst."""
    attack_type = prediction_data['prediction']
    confidence = prediction_data['confidence']
    indicators = prediction_data['indicators_found']
    
    # Build indicator string
    indicator_str = ", ".join(indicators[:3])
    
    if attack_type == "Normal Traffic":
        response = (
            f"✅ **Analysis Complete** — I've analyzed your input and I'm {confidence:.1f}% confident "
            f"this represents **normal, benign network activity**.\n\n"
            f"**Key indicators:** {indicator_str}\n\n"
            f"No immediate action is required. Continue standard monitoring and routine security audits."
        )
    else:
        severity = db_info['severity'] if db_info else "Unknown"
        severity_emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(severity, "⚪")
        
        response = (
            f"{severity_emoji} **Threat Detected: {attack_type}**\n\n"
            f"I'm **{confidence:.1f}% confident** this input indicates a **{attack_type}** attack. "
            f"Severity level: **{severity}**.\n\n"
            f"**Key indicators found:**\n"
        )
        for ind in indicators:
            response += f"  • {ind}\n"
        
        if db_info:
            response += (
                f"\n**What is this?**\n{db_info['description']}\n\n"
                f"**🛡️ Immediate Actions (Mitigation):**\n{db_info['mitigation']}\n\n"
                f"**🔒 Long-term Prevention:**\n{db_info['prevention']}"
            )
    
    return response

# ============================================================================
# CHAT ENDPOINT (Enhanced with conversational AI)
# ============================================================================

@app.route('/chat', methods=['POST'])
@login_required
def chat():
    data = request.get_json()
    if not data or 'query' not in data:
        return jsonify({'error': 'No query provided'}), 400
        
    user_query = data['query']
    
    # ML Prediction with confidence
    try:
        prediction_data = predict_attack_with_confidence(user_query)
    except Exception as e:
        print(f"Error predicting: {e}")
        prediction_data = {
            'prediction': "Normal Traffic",
            'confidence': 0.0,
            'probabilities': {},
            'indicators_found': ["Model error — defaulting to safe classification"]
        }

    attack_type = prediction_data['prediction']
    confidence = prediction_data['confidence']
    
    # Retrieve from DB
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Attack_Knowledge_Base WHERE Attack_Name = ?", (attack_type,))
    result = cursor.fetchone()
    
    db_info = None
    if result:
        db_info = {
            'attack_type': result['Attack_Name'],
            'description': result['Description'],
            'severity': result['Severity_Level'],
            'mitigation': result['Mitigation'],
            'prevention': result['Prevention'],
            'symptoms': result['Symptoms'],
            'indicators': result['Indicators']
        }
    
    # Generate conversational response
    ai_response = generate_conversational_response(prediction_data, db_info, user_query)
    
    # Build response object
    response = {
        'attack_type': attack_type,
        'confidence': confidence,
        'probabilities': prediction_data['probabilities'],
        'indicators_found': prediction_data['indicators_found'],
        'ai_response': ai_response,
        'description': db_info['description'] if db_info else "No detailed info found.",
        'severity': db_info['severity'] if db_info else "Unknown",
        'mitigation': db_info['mitigation'] if db_info else "Consult a security expert.",
        'prevention': db_info['prevention'] if db_info else "Unknown",
        'symptoms': db_info.get('symptoms', '') if db_info else '',
        'follow_up_prompts': _get_follow_up_prompts(attack_type)
    }
    
    # Save History
    cursor.execute(
        "INSERT INTO Threat_History (User_ID, User_Input, Attack_Type, Severity, Confidence) VALUES (?, ?, ?, ?, ?)",
        (request.user_id, user_query, response['attack_type'], response['severity'], confidence)
    )
    conn.commit()
    conn.close()

    return jsonify(response)

def _get_follow_up_prompts(attack_type):
    """Suggest relevant follow-up queries."""
    prompts = {
        "Brute Force": [
            "Show me RDP brute force patterns",
            "How to detect credential stuffing?",
            "What does Event ID 4625 indicate?"
        ],
        "SQL Injection": [
            "What is a blind SQL injection?",
            "Explain UNION-based SQL injection",
            "How do WAF rules detect SQLi?"
        ],
        "Phishing": [
            "How to analyze email headers for spoofing?",
            "What are signs of spear-phishing?",
            "Explain DMARC policy enforcement"
        ],
        "DDoS": [
            "Difference between volumetric and application layer DDoS?",
            "How does DNS amplification work?",
            "What is a SYN flood attack?"
        ],
        "Ransomware": [
            "How does ransomware spread via lateral movement?",
            "What is a Cobalt Strike beacon?",
            "How to recover from ransomware without paying?"
        ],
        "Cross-Site Scripting (XSS)": [
            "Explain DOM-based XSS vs Reflected XSS",
            "How does Content Security Policy prevent XSS?",
            "What is a polyglot XSS payload?"
        ],
        "Normal Traffic": [
            "Show me SSH brute force attack logs",
            "What does a phishing email look like?",
            "Simulate a DDoS traffic spike"
        ]
    }
    return prompts.get(attack_type, ["Tell me about common cyber threats"])

# ============================================================================
# HISTORY ENDPOINT
# ============================================================================

@app.route('/history', methods=['GET'])
@login_required
def get_history():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM Threat_History WHERE User_ID = ? ORDER BY Timestamp DESC LIMIT 50",
        (request.user_id,)
    )
    rows = cursor.fetchall()
    conn.close()
    
    history = []
    for row in rows:
        history.append({
            'id': row['Threat_ID'],
            'user_input': row['User_Input'],
            'attack_type': row['Attack_Type'],
            'severity': row['Severity'],
            'confidence': row['Confidence'],
            'timestamp': row['Timestamp']
        })
    return jsonify(history)

# ============================================================================
# KNOWLEDGE BASE ENDPOINT
# ============================================================================

@app.route('/knowledge', methods=['GET'])
@login_required
def get_knowledge():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Attack_Knowledge_Base")
    rows = cursor.fetchall()
    conn.close()
    
    knowledge = []
    for row in rows:
        knowledge.append({
            'attack_name': row['Attack_Name'],
            'description': row['Description'],
            'symptoms': row['Symptoms'],
            'indicators': row['Indicators'],
            'severity_level': row['Severity_Level'],
            'mitigation': row['Mitigation'],
            'prevention': row['Prevention']
        })
    return jsonify(knowledge)

# ============================================================================
# LIVE FEED — Simulated Real-Time Threat Monitor
# ============================================================================

SIMULATED_LOGS = [
    ("Failed password for root from {ip} port 22 ssh2", "Brute Force", "High"),
    ("HTTP 401 Unauthorized POST /api/login from {ip}", "Brute Force", "High"),
    ("GET /search?q=1' UNION SELECT username,password FROM users-- HTTP/1.1", "SQL Injection", "Critical"),
    ("WAF Alert: SQL Injection payload detected from {ip}", "SQL Injection", "Critical"),
    ("Email gateway blocked suspicious attachment from sender phish@{domain}", "Phishing", "High"),
    ("DKIM signature failed for sender from {domain}", "Phishing", "High"),
    ("Alert: Inbound traffic spike {bw}Gbps on port 443 from multiple IPs", "DDoS", "Critical"),
    ("SYN flood detected: {pps} packets/sec from randomized source IPs", "DDoS", "Critical"),
    ("File Integrity Monitor: {count} files renamed to .locked extension", "Ransomware", "Critical"),
    ("Process vssadmin.exe delete shadows executed on {host}", "Ransomware", "Critical"),
    ("WAF Alert: XSS payload detected in URI from {ip}", "Cross-Site Scripting (XSS)", "Medium"),
    ("CSP violation report from {ip} — inline script blocked", "Cross-Site Scripting (XSS)", "Medium"),
    ("HTTP 200 OK GET /index.html from {ip}", "Normal Traffic", "Low"),
    ("EventID 4624: Successful logon. Account: {user}", "Normal Traffic", "Low"),
    ("Routine database backup completed successfully on {host}", "Normal Traffic", "Low"),
    ("VPN connection established for user {user} from {ip}", "Normal Traffic", "Low"),
    ("DNS query resolved successfully for {domain}", "Normal Traffic", "Low"),
    ("SSL certificate renewal completed for {domain}", "Normal Traffic", "Low"),
]

def _random_ip():
    return f"{random.randint(10,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def _random_domain():
    domains = ["update-service.xyz", "microsoft-verify.net", "company.com", "internal.local", 
                "paypa1-secure.com", "google.com", "cloudflare.com", "banking-alert.org"]
    return random.choice(domains)

def _random_user():
    users = ["jdoe", "admin", "kthomas", "mwilliams", "jsmith", "agarcia", "root", "svc_backup"]
    return random.choice(users)

def _random_host():
    hosts = ["WS-045", "DC01", "fileserver01", "web-prod-03", "db-master", "DESKTOP-ABC123"]
    return random.choice(hosts)

@app.route('/live-feed', methods=['GET'])
@login_required
def live_feed():
    """Generate a simulated real-time threat event."""
    template, attack_type, severity = random.choice(SIMULATED_LOGS)
    
    log_entry = template.format(
        ip=_random_ip(),
        domain=_random_domain(),
        user=_random_user(),
        host=_random_host(),
        bw=random.randint(5, 200),
        pps=random.randint(10000, 500000),
        count=random.randint(100, 50000)
    )
    
    # Run through actual ML model for authenticity
    try:
        prediction_data = predict_attack_with_confidence(log_entry)
        predicted_type = prediction_data['prediction']
        confidence = prediction_data['confidence']
    except:
        predicted_type = attack_type
        confidence = 85.0
    
    event = {
        'timestamp': datetime.datetime.now().isoformat(),
        'log_entry': log_entry,
        'predicted_type': predicted_type,
        'severity': severity,
        'confidence': confidence,
        'source_ip': _random_ip(),
        'target': _random_host()
    }
    
    return jsonify(event)

# ============================================================================
# DASHBOARD STATS ENDPOINT
# ============================================================================

@app.route('/stats', methods=['GET'])
@login_required
def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) as total FROM Threat_History WHERE User_ID = ?", (request.user_id,))
    total = cursor.fetchone()['total']
    
    cursor.execute("SELECT COUNT(*) as count FROM Threat_History WHERE User_ID = ? AND Severity = 'Critical'", (request.user_id,))
    critical = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM Threat_History WHERE User_ID = ? AND Severity = 'High'", (request.user_id,))
    high = cursor.fetchone()['count']
    
    cursor.execute("SELECT COUNT(*) as count FROM Threat_History WHERE User_ID = ? AND Severity = 'Medium'", (request.user_id,))
    medium = cursor.fetchone()['count']
    
    cursor.execute(
        "SELECT Attack_Type, COUNT(*) as count FROM Threat_History WHERE User_ID = ? GROUP BY Attack_Type ORDER BY count DESC",
        (request.user_id,)
    )
    attack_counts = [{'type': r['Attack_Type'], 'count': r['count']} for r in cursor.fetchall()]
    
    cursor.execute(
        "SELECT Severity, COUNT(*) as count FROM Threat_History WHERE User_ID = ? GROUP BY Severity",
        (request.user_id,)
    )
    severity_counts = [{'severity': r['Severity'], 'count': r['count']} for r in cursor.fetchall()]
    
    conn.close()
    
    return jsonify({
        'total': total,
        'critical': critical,
        'high': high,
        'medium': medium,
        'low': total - critical - high - medium,
        'attack_counts': attack_counts,
        'severity_counts': severity_counts
    })

if __name__ == '__main__':
    # Ensure database exists
    if not os.path.exists(DB_PATH):
        print("Database not found! Please run python database/init_db.py first.")
    app.run(host='127.0.0.1', port=5000, debug=True)
