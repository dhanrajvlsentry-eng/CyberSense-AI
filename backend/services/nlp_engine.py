import pickle
import os

MODEL_DIR = os.path.dirname(os.path.dirname(__file__))
MODEL_DIR = os.path.join(MODEL_DIR, 'machine_learning')
MODEL_PATH = os.path.join(MODEL_DIR, 'model.pkl')
VEC_PATH = os.path.join(MODEL_DIR, 'vectorizer.pkl')

_model = None
_vectorizer = None

def load_models():
    global _model, _vectorizer
    if _model is None or _vectorizer is None:
        if not os.path.exists(MODEL_PATH) or not os.path.exists(VEC_PATH):
            raise Exception("Model files not found. Please run machine_learning/train_model.py first.")
        with open(MODEL_PATH, 'rb') as f:
            _model = pickle.load(f)
        with open(VEC_PATH, 'rb') as f:
            _vectorizer = pickle.load(f)

def predict_attack(text):
    """Returns the predicted attack type as a string."""
    load_models()
    X = _vectorizer.transform([text])
    prediction = _model.predict(X)
    return prediction[0]

def predict_attack_with_confidence(text):
    """Returns prediction with confidence scores and probability distribution."""
    load_models()
    X = _vectorizer.transform([text])
    prediction = _model.predict(X)[0]
    probabilities = _model.predict_proba(X)[0]
    classes = _model.classes_
    
    # Build probability dict sorted by confidence
    prob_dict = {}
    for cls, prob in zip(classes, probabilities):
        prob_dict[cls] = round(prob * 100, 2)
    
    sorted_probs = dict(sorted(prob_dict.items(), key=lambda x: x[1], reverse=True))
    confidence = prob_dict.get(prediction, 0.0)
    
    # Identify key indicators found in the text
    indicators = _extract_indicators(text, prediction)
    
    return {
        'prediction': prediction,
        'confidence': confidence,
        'probabilities': sorted_probs,
        'indicators_found': indicators
    }

def _extract_indicators(text, attack_type):
    """Extract key indicators from the text that led to the prediction."""
    text_lower = text.lower()
    indicators = []
    
    indicator_map = {
        "Brute Force": [
            ("failed password", "Failed password attempt detected"),
            ("failed login", "Login failure event"),
            ("4625", "Windows Event ID 4625 (Logon Failure)"),
            ("401 unauthorized", "HTTP 401 Unauthorized response"),
            ("account locked", "Account lockout indicator"),
            ("authentication failure", "Authentication failure event"),
            ("brute force", "Direct brute force signature"),
            ("credential stuffing", "Credential stuffing pattern"),
            ("failed logon", "Failed logon event"),
            ("password spray", "Password spray technique"),
        ],
        "SQL Injection": [
            ("union select", "UNION SELECT SQL keyword"),
            ("or '1'='1", "SQL tautology payload"),
            ("or 1=1", "SQL tautology payload"),
            ("drop table", "DROP TABLE command"),
            ("sql injection", "SQL injection signature"),
            ("sqli", "SQLi indicator"),
            ("' --", "SQL comment injection"),
            ("exec xp_", "SQL Server command execution"),
            ("information_schema", "Schema enumeration attempt"),
            ("waitfor delay", "Time-based blind SQLi"),
            ("syntax error", "SQL syntax error"),
        ],
        "Phishing": [
            ("phish", "Phishing indicator"),
            ("suspicious email", "Suspicious email report"),
            ("typosquatting", "Typosquatting domain"),
            ("spf", "SPF authentication check"),
            ("dkim", "DKIM signature check"),
            ("dmarc", "DMARC policy check"),
            ("credential harvest", "Credential harvesting page"),
            ("impersonation", "Identity impersonation"),
            ("spoofed", "Email spoofing"),
            ("fake login", "Fake login page"),
            (".vbs", "Malicious VBS attachment"),
        ],
        "DDoS": [
            ("ddos", "DDoS signature"),
            ("flood", "Flood attack pattern"),
            ("traffic spike", "Abnormal traffic spike"),
            ("syn packet", "SYN flood indicator"),
            ("amplification", "Amplification attack"),
            ("503 service unavailable", "Service unavailable error"),
            ("connection exhaustion", "Connection exhaustion"),
            ("gbps", "High bandwidth indicator"),
            ("under attack", "Under attack mode"),
            ("volumetric", "Volumetric attack"),
        ],
        "Ransomware": [
            ("ransomware", "Ransomware signature"),
            ("encrypt", "Encryption activity"),
            (".locked", "Ransomware file extension"),
            (".ryuk", "Ryuk ransomware"),
            ("ransom note", "Ransom note detected"),
            ("vssadmin", "Shadow copy deletion"),
            ("shadow", "Volume shadow copy manipulation"),
            ("c2 node", "Command and Control communication"),
            ("tor", "Tor network communication"),
            ("wannacry", "WannaCry ransomware"),
            ("cobalt strike", "Cobalt Strike beacon"),
        ],
        "Cross-Site Scripting (XSS)": [
            ("<script>", "Script tag injection"),
            ("xss", "XSS signature"),
            ("onerror=", "Event handler injection"),
            ("javascript:", "JavaScript URI"),
            ("document.cookie", "Cookie access attempt"),
            ("innerhtml", "DOM manipulation"),
            ("eval(", "JavaScript eval execution"),
            ("alert(", "Alert-based XSS test"),
            ("svg/onload", "SVG event handler"),
            ("csp violation", "CSP violation"),
        ],
    }
    
    patterns = indicator_map.get(attack_type, [])
    for pattern, description in patterns:
        if pattern in text_lower:
            indicators.append(description)
    
    if not indicators:
        indicators.append("Pattern matched via ML feature analysis")
    
    return indicators[:5]  # Return top 5 indicators
