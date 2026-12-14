import numpy as np
import pandas as pd
import os

np.random.seed(42)

def generate_data(n=5000):

    data = []

    for _ in range(n):

        packet_count = np.random.randint(10, 5000)
        bytes_transferred = np.random.randint(100, 500000)
        duration = np.random.uniform(0.1, 300)
        failed_logins = np.random.randint(0, 20)
        ports_accessed = np.random.randint(1, 100)

        # Rule-based synthetic labels
        if failed_logins > 10 or ports_accessed > 70:
            threat = "Malicious"
        elif packet_count > 3500 or failed_logins > 5 or ports_accessed > 50:
            threat = "Suspicious"
        else:
            threat = "Normal"

        # Synthetic risk score
        risk = min(
            100,
            failed_logins * 5
            + ports_accessed * 0.5
            + packet_count * 0.01
        )

        data.append([
            packet_count,
            bytes_transferred,
            duration,
            failed_logins,
            ports_accessed,
            threat,
            round(risk, 2)
        ])

    columns = [
        "packet_count",
        "bytes_transferred",
        "duration",
        "failed_logins",
        "ports_accessed",
        "threat",
        "risk_score"
    ]

    df = pd.DataFrame(data, columns=columns)

    os.makedirs("data", exist_ok=True)

    df.to_csv("data/synthetic_cyber_data.csv", index=False)

    print("Synthetic dataset generated successfully!")
    print("Total records:", len(df))
    print(df.head())


if __name__ == "__main__":
    generate_data()
