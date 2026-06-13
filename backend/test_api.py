import sys
import os
import json

# Ensure backend is in path
sys.path.append(os.path.dirname(__file__))

from app import app

def test_chat(query):
    print(f"\n--- Testing Query: '{query}' ---")
    with app.test_client() as client:
        response = client.post('/chat', json={'query': query})
        data = json.loads(response.data)
        
        print(f"Predicted Attack: {data.get('attack_type')}")
        print(f"Severity:         {data.get('severity')}")
        print(f"Mitigation:       {data.get('mitigation')}")
        print("-" * 50)

if __name__ == '__main__':
    queries = [
        "Multiple failed root logins from 192.168.1.55 port 22",
        "WAF blocked payload: UNION SELECT NULL, NULL, NULL--",
        "User downloaded a suspicious invoice.vbs from an unknown email",
        "Massive influx of SYN packets dropping firewall connections",
        "All files in the directory were renamed to .ryuk",
        "User successfully accessed the internal payroll system"
    ]
    
    for q in queries:
        test_chat(q)
