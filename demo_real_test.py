from agents import analyze_alert

alert = {
    "source_ip": "192.168.1.5",
    "destination_ip": "10.0.0.8",
    "attack_type": "Port Scan",
    "severity": "High",
    "confidence": 0.95,
    "description": "Suspicious scanning activity detected"
}

result = analyze_alert(alert)

print("\n===== REAL GEMINI AGENT RESULT =====")
print(result)