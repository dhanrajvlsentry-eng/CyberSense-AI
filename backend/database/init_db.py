import sqlite3
import os
import hashlib

DB_PATH = os.path.join(os.path.dirname(__file__), 'cybersense.db')
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), 'schema.sql')

KNOWLEDGE_BASE_DATA = [
    (
        "Brute Force",
        "A brute-force attack involves submitting many passwords or passphrases with the hope of eventually guessing correctly. (MITRE T1110)",
        "Multiple failed login attempts followed by a successful login. Account lockouts.",
        "Windows Event ID 4625 (Logon Failure), 4624 (Logon Success). High frequency of HTTP 401 Unauthorized responses.",
        "High",
        "Implement account lockout policies (e.g., lock after 5 failed attempts). Enforce strong password complexity. Deploy CAPTCHA on login forms.",
        "Block the offending IP address at the firewall. Require immediate password reset for the targeted account. Enforce Multi-Factor Authentication (MFA)."
    ),
    (
        "SQL Injection",
        "Injection of malicious SQL commands via user input to manipulate the backend database. (MITRE T1190)",
        "Unexpected database syntax errors in application logs. Unauthorized data exfiltration or modified records.",
        "Web server logs containing characters like `' OR 1=1 --`, `UNION SELECT`, or `WAITFOR DELAY` in URL parameters or form data.",
        "Critical",
        "Use Parameterized Queries (Prepared Statements) exclusively. Implement Input Validation and Web Application Firewalls (WAF).",
        "Take the affected application offline temporarily. Identify and patch the vulnerable endpoint. Audit database transaction logs for data breach scope."
    ),
    (
        "Phishing",
        "Deceptive communications designed to trick users into revealing sensitive information or deploying malware. (MITRE T1566)",
        "Users reporting suspicious emails. Unexpected password reset requests. Traffic to newly registered, untrusted domains.",
        "Emails failing SPF/DKIM/DMARC checks. URLs containing typosquatting (e.g., paypa1.com). Suspicious attachments (.exe, .vbs, .scr).",
        "High",
        "Implement Email Authentication Protocols (DMARC, SPF, DKIM). Conduct regular Security Awareness Training. Use endpoint anti-phishing protection.",
        "Isolate any host that clicked the link. Force password resets for affected users. Block the malicious domain/IP on the proxy/firewall."
    ),
    (
        "DDoS",
        "Distributed Denial of Service aims to overwhelm a system, network, or application, rendering it inaccessible. (MITRE T1498)",
        "Unavailability of web services. Extreme spikes in inbound network traffic. High CPU/RAM utilization on web servers without correlating user activity.",
        "Thousands of connection requests from distributed geographical IP addresses. UDP amplification floods, SYN floods, or HTTP GET floods.",
        "Critical",
        "Deploy a DDoS mitigation service (e.g., Cloudflare, AWS Shield). Configure edge routers to drop malformed packets. Implement rate limiting.",
        "Route traffic through scrubbing centers. Geo-block traffic if the attack originates from specific unexpected countries. Scale up server resources temporarily."
    ),
    (
        "Ransomware",
        "Malware that encrypts a victim's files and demands payment in exchange for the decryption key. (MITRE T1486)",
        "Users unable to access files. Files appended with strange extensions (e.g., .encrypted, .ryuk). Ransom notes appearing on desktops.",
        "High volume of file modification events on file servers. Connections to known Command and Control (C2) Tor nodes. Disabling of Volume Shadow Copies (vssadmin delete shadows).",
        "Critical",
        "Maintain regular, offline, and immutable backups. Use advanced Endpoint Detection and Response (EDR) solutions. Disable unnecessary RDP access.",
        "Immediately disconnect infected machines from the network. Do NOT pay the ransom. Restore systems from known clean offline backups. Report to authorities."
    ),
    (
        "Cross-Site Scripting (XSS)",
        "Injection of malicious client-side scripts into web pages viewed by other users. (MITRE T1189)",
        "Users reporting stolen session cookies. Unauthorized actions performed on behalf of authenticated users. Defaced web pages.",
        "Web logs showing `<script>` tags, `javascript:` URIs, or `onerror=` handlers in query parameters.",
        "Medium",
        "Context-aware output encoding. Implement strict Content Security Policy (CSP) headers. Sanitize user input.",
        "Invalidate all active user sessions to prevent cookie replay. Patch the vulnerable input/output vector. Remove any persistent malicious scripts from the database."
    ),
    (
        "Normal Traffic",
        "Standard, expected network and application usage patterns.",
        "Consistent response times. Expected geographical traffic distribution.",
        "Standard HTTP 200 OK logs. Normal user authentication patterns (Windows Event ID 4624).",
        "Low",
        "Continue standard continuous monitoring and routine security audits.",
        "No mitigation required."
    )
]

def hash_password(password):
    """Hash a password using SHA-256 with salt for demo purposes."""
    salt = "cybersense_salt_2026"
    return hashlib.sha256(f"{salt}{password}".encode()).hexdigest()

def init_db():
    print(f"Initializing database at {DB_PATH}")
    
    # Remove old DB if exists
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    with open(SCHEMA_PATH, 'r') as f:
        cursor.executescript(f.read())
        
    print("Schema created successfully.")
    
    # Seed default demo user
    demo_password_hash = hash_password("CyberSense2026")
    cursor.execute(
        "INSERT INTO Users (Username, Password_Hash) VALUES (?, ?)",
        ("admin", demo_password_hash)
    )
    print("Demo user created: admin / CyberSense2026")
    
    # Seed knowledge base
    cursor.executemany('''
        INSERT INTO Attack_Knowledge_Base (Attack_Name, Description, Symptoms, Indicators, Severity_Level, Prevention, Mitigation)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', KNOWLEDGE_BASE_DATA)
    
    conn.commit()
    print("Knowledge base seeded successfully with REALISTIC threat data.")
    
    conn.close()

if __name__ == '__main__':
    init_db()
