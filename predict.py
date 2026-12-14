import joblib
import pandas as pd


# ==========================================
# LOAD MACHINE LEARNING MODELS
# ==========================================

FEATURES = [
    "packet_count",
    "bytes_transferred",
    "duration",
    "failed_logins",
    "ports_accessed"
]

def reload_models():
    global threat_model, risk_model

    threat_model = joblib.load("models/threat_model.pkl")
    risk_model = joblib.load("models/risk_model.pkl")


reload_models()


# ==========================================
# RISK LEVEL CLASSIFICATION
# ==========================================

def get_risk_level(score):

    if score <= 30:
        return "Low"

    elif score <= 60:
        return "Medium"

    elif score <= 80:
        return "High"

    return "Critical"


# ==========================================
# THREAT SEVERITY
# ==========================================

def get_severity(threat, risk):

    if threat == "Malicious" or risk > 80:
        return "Critical"

    elif threat == "Suspicious" or risk > 60:
        return "High"

    elif risk > 30:
        return "Medium"

    return "Low"


# ==========================================
# EXPLAINABLE AI
# ==========================================

def explain_activity(packet_count, bytes_transferred,
                     duration, failed_logins, ports_accessed):

    factors = []

    if failed_logins > 10:
        factors.append({
            "factor": "Excessive Failed Logins",
            "value": failed_logins,
            "severity": "Critical",
            "description": "A high number of unsuccessful login attempts was detected."
        })

    elif failed_logins > 5:
        factors.append({
            "factor": "Multiple Failed Logins",
            "value": failed_logins,
            "severity": "High",
            "description": "Repeated unsuccessful login attempts were detected."
        })

    if ports_accessed > 70:
        factors.append({
            "factor": "Excessive Port Access",
            "value": ports_accessed,
            "severity": "Critical",
            "description": "A large number of network ports were accessed."
        })

    elif ports_accessed > 50:
        factors.append({
            "factor": "Unusual Port Access",
            "value": ports_accessed,
            "severity": "High",
            "description": "Unusually high port access activity was detected."
        })

    if packet_count > 3500:
        factors.append({
            "factor": "High Packet Activity",
            "value": packet_count,
            "severity": "High",
            "description": "Network packet activity exceeded the configured threshold."
        })

    if bytes_transferred > 250000:
        factors.append({
            "factor": "High Data Transfer",
            "value": bytes_transferred,
            "severity": "Medium",
            "description": "A large amount of data was transferred."
        })

    if not factors:
        factors.append({
            "factor": "No Major Warning Indicators",
            "value": "Normal",
            "severity": "Low",
            "description": "No configured high-risk indicators were detected."
        })

    return factors


# ==========================================
# SECURITY RECOMMENDATIONS
# ==========================================

def get_recommendations(threat, risk, factors):

    recommendations = []

    if threat == "Malicious":
        recommendations.append(
            "Investigate the detected malicious network activity."
        )

    if risk > 80:
        recommendations.append(
            "Prioritize this activity for immediate security review."
        )

    if risk > 60:
        recommendations.append(
            "Monitor the network connection for further suspicious behaviour."
        )

    factor_names = [item["factor"] for item in factors]

    if "Excessive Failed Logins" in factor_names or \
       "Multiple Failed Logins" in factor_names:

        recommendations.append(
            "Review login attempts and consider additional authentication controls."
        )

    if "Excessive Port Access" in factor_names or \
       "Unusual Port Access" in factor_names:

        recommendations.append(
            "Review accessed ports and restrict unnecessary network services."
        )

    if "High Data Transfer" in factor_names:
        recommendations.append(
            "Investigate unusual data transfer activity."
        )

    if not recommendations:
        recommendations.append(
            "Continue routine network monitoring."
        )

    return recommendations


# ==========================================
# MAIN THREAT AND RISK PREDICTION
# ==========================================

def predict_threat(packet_count, bytes_transferred, duration,
                   failed_logins, ports_accessed):

    data = pd.DataFrame(
        [[packet_count, bytes_transferred, duration,
          failed_logins, ports_accessed]],
        columns=FEATURES
    )

    # Threat classification
    threat = str(threat_model.predict(data)[0])

    # Class probabilities
    probabilities = threat_model.predict_proba(data)[0]

    confidence = round(float(max(probabilities)) * 100, 2)

    class_probabilities = {
        str(label): round(float(prob) * 100, 2)
        for label, prob in zip(
            threat_model.classes_,
            probabilities
        )
    }

    # Risk prediction
    risk = float(risk_model.predict(data)[0])

    risk = max(0, min(100, round(risk, 2)))

    risk_level = get_risk_level(risk)

    # Threat severity
    severity = get_severity(threat, risk)

    # Explainable AI indicators
    factors = explain_activity(
        packet_count,
        bytes_transferred,
        duration,
        failed_logins,
        ports_accessed
    )

    # Feature importance from trained classifier
    feature_importance = {
        feature: round(float(value) * 100, 2)
        for feature, value in zip(
            FEATURES,
            threat_model.feature_importances_
        )
    }

    # Sort important features
    feature_importance = dict(
        sorted(
            feature_importance.items(),
            key=lambda item: item[1],
            reverse=True
        )
    )

    # Recommendations
    recommendations = get_recommendations(
        threat,
        risk,
        factors
    )

    return {

        "threat": threat,

        "confidence": confidence,

        "class_probabilities": class_probabilities,

        "risk_score": risk,

        "risk_level": risk_level,

        "severity": severity,

        "risk_factors": factors,

        "feature_importance": feature_importance,

        "recommendations": recommendations

    }


# ==========================================
# TESTING
# ==========================================

if __name__ == "__main__":

    test_cases = [

        ("Normal Activity", 500, 50000, 30, 1, 10),

        ("Suspicious Activity", 4000, 200000, 7, 50, 60),

        ("Malicious Activity", 4500, 300000, 20, 15, 85)

    ]

    for name, packets, bytes_sent, duration, logins, ports in test_cases:

        result = predict_threat(
            packets,
            bytes_sent,
            duration,
            logins,
            ports
        )

        print("\n", name)
        print("-" * 40)

        for key, value in result.items():
            print(key, ":", value)