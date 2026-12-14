from flask import Flask, render_template, request, jsonify, send_file
import predict as predictor
import pandas as pd
import os
import json
from datetime import datetime
from packet_monitor import monitor

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "data", "synthetic_cyber_data.csv")
ALERT_FILE = os.path.join(BASE_DIR, "data", "security_alerts.json")

FEATURES = [
    "packet_count",
    "bytes_transferred",
    "duration",
    "failed_logins",
    "ports_accessed"
]


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def load_dataset():
    return pd.read_csv(DATA_FILE)


def save_alert(result, activity):

    alerts = []

    if os.path.exists(ALERT_FILE):
        try:
            with open(ALERT_FILE, "r") as file:
                alerts = json.load(file)
        except (json.JSONDecodeError, OSError):
            alerts = []

    alert = {
        "id": len(alerts) + 1,
        "timestamp": datetime.now().isoformat(),
        "threat": result["threat"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "severity": result["severity"],
        "activity": activity
    }

    alerts.insert(0, alert)

    with open(ALERT_FILE, "w") as file:
        json.dump(alerts[:500], file, indent=4)


def validate_activity(data):

    if not isinstance(data, dict):
        raise ValueError("Invalid request data")

    values = {}

    for field in FEATURES:

        if field not in data:
            raise ValueError(f"Missing field: {field}")

        value = float(data[field])

        if not pd.notna(value) or value < 0:
            raise ValueError(f"Invalid value for {field}")

        values[field] = value

    if values["duration"] <= 0:
        raise ValueError("Duration must be greater than zero")

    if any(values[field] != int(values[field])
           for field in ["packet_count", "bytes_transferred",
                         "failed_logins", "ports_accessed"]):
        raise ValueError("Count values must be whole numbers")

    if values["ports_accessed"] > 65535:
        raise ValueError("Ports accessed cannot exceed 65535")

    return values


# ==========================================
# HOME
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================
# THREAT DETECTION
# ==========================================

@app.route("/predict", methods=["POST"])
def predict():

    try:
        data = request.get_json(silent=True)
        activity = validate_activity(data)

        result = predictor.predict_threat(**activity)

        save_alert(result, activity)

        return jsonify(result)

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except Exception:
        app.logger.exception("Prediction failed")
        return jsonify({"error": "Prediction could not be completed"}), 500


# ==========================================
# DASHBOARD ANALYTICS
# ==========================================

@app.route("/dashboard-data")
def dashboard_data():

    try:
        df = load_dataset()

        return jsonify({
            "total_records": int(len(df)),
            "normal": int((df["threat"] == "Normal").sum()),
            "suspicious": int((df["threat"] == "Suspicious").sum()),
            "malicious": int((df["threat"] == "Malicious").sum()),
            "average_risk": round(float(df["risk_score"].mean()), 2),
            "maximum_risk": round(float(df["risk_score"].max()), 2),
            "minimum_risk": round(float(df["risk_score"].min()), 2),
            "risk_distribution": {
                "Low": int((df["risk_score"] <= 30).sum()),
                "Medium": int(((df["risk_score"] > 30) & (df["risk_score"] <= 60)).sum()),
                "High": int(((df["risk_score"] > 60) & (df["risk_score"] <= 80)).sum()),
                "Critical": int((df["risk_score"] > 80).sum())
            }
        })

    except Exception:
        app.logger.exception("Dashboard analytics failed")
        return jsonify({"error": "Dashboard data unavailable"}), 500


# ==========================================
# DATASET PREVIEW
# ==========================================

@app.route("/dataset-preview")
def dataset_preview():

    try:
        df = load_dataset()
        search = request.args.get("search", "").strip()

        if search:
            mask = df.astype(str).apply(
                lambda column: column.str.contains(
                    search, case=False, na=False
                )
            ).any(axis=1)

            df = df[mask]

        page = max(1, request.args.get("page", 1, type=int))
        limit = min(100, max(1, request.args.get("limit", 10, type=int)))

        total = len(df)
        start = (page - 1) * limit

        records = df.iloc[start:start + limit].to_dict(orient="records")

        return jsonify({
            "total_records": int(total),
            "page": page,
            "limit": limit,
            "records": records
        })

    except Exception:
        app.logger.exception("Dataset preview failed")
        return jsonify({"error": "Dataset preview unavailable"}), 500


# ==========================================
# DATASET DOWNLOAD
# ==========================================

@app.route("/download-dataset")
def download_dataset():

    try:
        return send_file(
            DATA_FILE,
            as_attachment=True,
            download_name="cybershield_dataset.csv"
        )

    except Exception:
        app.logger.exception("Dataset download failed")
        return jsonify({"error": "Dataset download failed"}), 500


# ==========================================
# BULK ANALYSIS
# ==========================================

@app.route("/bulk-analyze", methods=["POST"])
def bulk_analyze():

    try:
        if "file" not in request.files:
            return jsonify({"error": "Please upload a CSV file"}), 400

        file = request.files["file"]

        if not file.filename.lower().endswith(".csv"):
            return jsonify({"error": "Only CSV files are supported"}), 400

        df = pd.read_csv(file)

        if len(df) == 0:
            return jsonify({"error": "CSV file is empty"}), 400

        if len(df) > 10000:
            return jsonify({"error": "Maximum 10,000 records allowed"}), 400

        missing = [field for field in FEATURES if field not in df.columns]

        if missing:
            return jsonify({
                "error": "Missing columns: " + ", ".join(missing)
            }), 400

        results = []

        for index, row in df.iterrows():
            activity = validate_activity(row.to_dict())
            prediction = predictor.predict_threat(**activity)

            results.append({
                "record": int(index + 1),
                **activity,
                **prediction
            })

        output = pd.DataFrame(results)

        summary = {
            "total_analyzed": len(output),
            "normal": int((output["threat"] == "Normal").sum()),
            "suspicious": int((output["threat"] == "Suspicious").sum()),
            "malicious": int((output["threat"] == "Malicious").sum()),
            "high_risk": int((output["risk_score"] > 60).sum())
        }

        return jsonify({
            "message": "Bulk analysis completed",
            "summary": summary,
            "results": results
        })

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except Exception:
        app.logger.exception("Bulk analysis failed")
        return jsonify({"error": "Bulk analysis failed"}), 500


# ==========================================
# SECURITY ALERTS
# ==========================================

@app.route("/alerts")
def alerts():

    try:
        if not os.path.exists(ALERT_FILE):
            return jsonify({"total_alerts": 0, "alerts": []})

        with open(ALERT_FILE, "r") as file:
            data = json.load(file)

        severity = request.args.get("severity", "").lower()

        if severity:
            data = [
                alert for alert in data
                if alert["severity"].lower() == severity
            ]

        return jsonify({
            "total_alerts": len(data),
            "alerts": data
        })

    except Exception:
        app.logger.exception("Alert retrieval failed")
        return jsonify({"error": "Alerts unavailable"}), 500


# ==========================================
# WHAT-IF SIMULATOR
# ==========================================

@app.route("/what-if", methods=["POST"])
def what_if():

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({"error": "Invalid request data"}), 400

        baseline = validate_activity(data.get("baseline"))
        modified = validate_activity(data.get("modified"))

        original_result = predictor.predict_threat(**baseline)
        modified_result = predictor.predict_threat(**modified)

        return jsonify({
            "original": original_result,
            "modified": modified_result,
            "risk_change": round(
                modified_result["risk_score"] - original_result["risk_score"], 2
            ),
            "threat_changed": original_result["threat"] != modified_result["threat"]
        })

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except Exception:
        app.logger.exception("What-if simulation failed")
        return jsonify({"error": "Simulation failed"}), 500


# ==========================================
# MODEL ANALYTICS
# ==========================================

@app.route("/model-analytics")
def model_analytics():

    try:
        model = predictor.threat_model

        importance = {
            feature: round(float(value) * 100, 2)
            for feature, value in zip(FEATURES, model.feature_importances_)
        }

        return jsonify({
            "algorithm": "Random Forest Classifier",
            "risk_algorithm": "Random Forest Regressor",
            "features": FEATURES,
            "threat_categories": [
                str(category) for category in model.classes_
            ],
            "feature_importance": importance
        })

    except Exception:
        app.logger.exception("Model analytics failed")
        return jsonify({"error": "Model analytics unavailable"}), 500


# ==========================================
# DATASET REGENERATION
# ==========================================

@app.route("/generate", methods=["POST"])
def generate():

    try:
        from generate_data import generate_data
        from train_model import train_models

        generate_data()
        metrics = train_models()
        predictor.reload_models()

        return jsonify({
            "message": "Dataset regenerated and models retrained successfully!",
            "metrics": metrics
        })

    except Exception:
        app.logger.exception("Dataset regeneration failed")
        return jsonify({"error": "Dataset regeneration failed"}), 500


# ==========================================
# LIVE NETWORK MONITORING
# ==========================================

@app.route("/live/start", methods=["POST"])
def start_live_monitoring():

    try:
        result = monitor.start()
        return jsonify(result)

    except Exception as error:
        app.logger.exception("Live monitoring start failed")
        return jsonify({
            "status": "Error",
            "error": str(error)
        }), 500


@app.route("/live/stop", methods=["POST"])
def stop_live_monitoring():

    try:
        result = monitor.stop()
        return jsonify(result)

    except Exception as error:
        app.logger.exception("Live monitoring stop failed")
        return jsonify({
            "status": "Error",
            "error": str(error)
        }), 500


@app.route("/live/data", methods=["GET"])
def live_monitoring_data():

    return jsonify(monitor.get_data())


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)