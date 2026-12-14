import pandas as pd
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
from sklearn.metrics import (
    accuracy_score,
    mean_absolute_error,
    classification_report,
    confusion_matrix
)


def train_models():

    # Load synthetic dataset
    df = pd.read_csv("data/synthetic_cyber_data.csv")

    features = [
        "packet_count",
        "bytes_transferred",
        "duration",
        "failed_logins",
        "ports_accessed"
    ]

    X = df[features]

    # THREAT CLASSIFICATION
    y_threat = df["threat"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y_threat,
        test_size=0.2,
        random_state=42,
        stratify=y_threat
    )

    threat_model = RandomForestClassifier(
        n_estimators=100,
        random_state=42
    )

    threat_model.fit(X_train, y_train)

    predictions = threat_model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    print("\n========== THREAT DETECTION ==========")
    print("Accuracy:", round(accuracy * 100, 2), "%")

    print("\nClassification Report:")
    print(classification_report(y_test, predictions))

    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    # RISK PREDICTION
    y_risk = df["risk_score"]

    X_train_r, X_test_r, y_train_r, y_test_r = train_test_split(
        X, y_risk,
        test_size=0.2,
        random_state=42
    )

    risk_model = RandomForestRegressor(
        n_estimators=100,
        random_state=42
    )

    risk_model.fit(X_train_r, y_train_r)

    risk_predictions = risk_model.predict(X_test_r)

    mae = mean_absolute_error(y_test_r, risk_predictions)

    print("\n========== RISK PREDICTION ==========")
    print("Mean Absolute Error:", round(mae, 2))

    # SAVE MODELS
    os.makedirs("models", exist_ok=True)

    joblib.dump(threat_model, "models/threat_model.pkl")
    joblib.dump(risk_model, "models/risk_model.pkl")

    print("\nModels saved successfully!")

    return {
        "accuracy": round(accuracy * 100, 2),
        "mae": round(mae, 2)
    }


if __name__ == "__main__":
    train_models()
