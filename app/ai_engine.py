import os
import json
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest

MODEL_DIR = "storage/models"
META_DIR = "storage/metadata"

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(META_DIR, exist_ok=True)

models = {}

def get_model_path(device_id):

    return os.path.join(
        MODEL_DIR,
        f"{device_id}.pkl"
    )

def get_meta_path(device_id):

    return os.path.join(
        META_DIR,
        f"{device_id}.json"
    )

def build_features(logs):

    data = []

    for log in logs:

        hour = getattr(log, "hour", 0)

        off_hours = (
            1
            if hour < 9 or hour > 22
            else 0
        )

        data.append([
            int(log.connected),
            int(log.update_available),
            int(log.authorized),
            hour,
            off_hours
        ])

    return pd.DataFrame(
        data,
        columns=[
            "connected",
            "update",
            "authorized",
            "hour",
            "off_hours"
        ]
    )

def load_model(device_id):

    path = get_model_path(device_id)

    if os.path.exists(path):

        models[device_id] = joblib.load(path)

        return models[device_id]

    return None

def save_metadata(device_id, logs_count):

    meta = {
        "device_id": device_id,
        "logs_entrenados": logs_count
    }

    with open(
        get_meta_path(device_id),
        "w"
    ) as f:

        json.dump(
            meta,
            f,
            indent=4
        )

def load_metadata(device_id):

    path = get_meta_path(device_id)

    if not os.path.exists(path):
        return None

    with open(
        path,
        "r"
    ) as f:

        return json.load(f)

def train_model(logs, device_id):

    # No entrenar con una cantidad insuficiente de datos
    if len(logs) < 5:
        return

    df = build_features(logs)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42
    )

    model.fit(df)

    joblib.dump(
        model,
        get_model_path(device_id)
    )

    models[device_id] = model

    save_metadata(
        device_id,
        len(logs)
    )

    print(
        f"Modelo entrenado para {device_id}"
    )


def get_model(device_id):

    if device_id in models:
        return models[device_id]

    return load_model(device_id)


def calculate_dynamic_score(
    device,
    logs,
    device_id,
    hostname
):

    if not device.get("connected"):

        return 0

    if hostname.lower() == "serverztna":

        score = 0

        if not device.get("authorized"):

            score += 45

        if device.get("update"):

            score += 20

        return round(
            min(max(score, 0), 100),
            2
        )


    model = get_model(device_id)

    # Si todavía no existe un modelo,
    # utilizamos únicamente las reglas objetivas.
    if model is None:

        score = 0

        if not device.get("authorized"):

            score += 70

        if device.get("update"):

            score += 35

        if device.get("off_hours"):

            score += 40

        return round(
            min(max(score, 0), 100),
            2
        )


    df = pd.DataFrame(
        [device],
        columns=[
            "connected",
            "update",
            "authorized",
            "hour",
            "off_hours"
        ]
    )

    anomaly = model.decision_function(df)[0]

    anomaly_score = (
        1 - anomaly
    ) * 35

    score = anomaly_score


    # Dispositivo no autorizado
    if not device.get("authorized"):

        score += 70


    # Actualización pendiente
    if device.get("update"):

        score += 35


    # Fuera del horario permitido
    if device.get("off_hours"):

        score += 40

    score = min(
        max(score, 0),
        100
    )


    return round(
        score,
        2
    )

def calculate_risk(score):

    if score < 50:

        return "low"

    elif score < 70:

        return "medium"

    else:

        return "high"