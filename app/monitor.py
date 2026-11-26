from apscheduler.schedulers.background import BackgroundScheduler

from app.tailscale import get_devices
from app.security import calculate_event
from app.actions import expire_device
from app.database import SessionLocal
from app.models import DeviceLog

from app.auth_detection import detect_auth_attack

from app.ai_engine import (
    train_model,
    calculate_dynamic_score,
    calculate_risk
)

from datetime import datetime, timedelta


MIN_LOGS_ENTRENAMIENTO = 5
LOGS_PARA_REENTRENAR = 5

SECURITY_EXCLUDED_DEVICES = {
    "serverztna"
}

ACTION_EXCLUDED_DEVICES = {
    "serverztna"
}

SERVER_DEVICES = {
    "serverztna"
}

def monitor_devices():

    db = SessionLocal()

    try:

        devices = get_devices()

        for d in devices:

            device_id = d.get("id")
            hostname = d.get("hostname")

            if not device_id or not hostname:
                continue

            if hostname.lower() in {
                h.lower() for h in SECURITY_EXCLUDED_DEVICES
            }:

                print(
                    f"{hostname} | excluido del monitoreo de seguridad"
                )

                continue


            latest_log = (
                db.query(DeviceLog)
                .filter(DeviceLog.device_id == device_id)
                .order_by(DeviceLog.created_at.desc())
                .first()
            )


            previous_connected = (
                latest_log.connected
                if latest_log
                else None
            )


            event = calculate_event(
                d,
                previous_connected
            )


            hour = datetime.now().hour


            if hostname in SERVER_DEVICES:

                device_data = {
                    "connected": 1
                    if d.get("connectedToControl")
                    else 0,

                    "update": 1
                    if d.get("updateAvailable")
                    else 0,

                    "authorized": 1
                    if d.get("authorized")
                    else 0,

                    "hour": hour,

                    "off_hours": 0
                }

            else:

                device_data = {
                    "connected": 1
                    if d.get("connectedToControl")
                    else 0,

                    "update": 1
                    if d.get("updateAvailable")
                    else 0,

                    "authorized": 1
                    if d.get("authorized")
                    else 0,

                    "hour": hour,

                    "off_hours":
                        1
                        if (hour < 9 or hour > 22)
                        else 0
                }

            device_logs = (
                db.query(DeviceLog)
                .filter(DeviceLog.device_id == device_id)
                .all()
            )


            print(
                f"{hostname} | logs={len(device_logs)}"
            )


            if (
                len(device_logs) >= MIN_LOGS_ENTRENAMIENTO
                and len(device_logs) % LOGS_PARA_REENTRENAR == 0
            ):

                train_model(
                    device_logs,
                    device_id
                )


            score = calculate_dynamic_score(
                device_data,
                device_logs,
                device_id,
                hostname
            )

            risk = calculate_risk(score)

            if not d.get("authorized"):

                risk = "high"

            elif d.get("updateAvailable"):

                if risk == "low":
                    risk = "medium"

            elif device_data["off_hours"] == 1:

                if risk == "low":
                    risk = "medium"


            print(
                hostname,
                "score=", score,
                "risk=", risk,
                "update=", d.get("updateAvailable"),
                "authorized=", d.get("authorized")
            )

            incident = "Sin incidentes"
            action = "Sin acción"

            if not d.get("connectedToControl"):

                risk = "low"

            else:

                if not d.get("authorized"):

                    incident = "Dispositivo no autorizado"
                    action = "Sesión expirada"

                elif device_data["off_hours"] == 1:

                    incident = (
                        "Conexión fuera del horario permitido"
                    )


                    if hostname in ACTION_EXCLUDED_DEVICES:

                        action = "Monitoreado (Servidor)"

                    else:

                        action = "Sesión expirada"

                elif d.get("updateAvailable"):

                    incident = "Actualización pendiente"
                    action = "Advertencia"

                elif detect_auth_attack(
                    db,
                    device_id,
                    event
                ):

                    incident = (
                        "Actividad sospechosa de autenticación"
                    )

                    action = "Sesión expirada"

                    risk = "high"

            save_incident = True

            if incident != "Sin incidentes":

                last_same_incident = (
                    db.query(DeviceLog)
                    .filter(
                        DeviceLog.device_id == device_id
                    )
                    .filter(
                        DeviceLog.incident == incident
                    )
                    .order_by(
                        DeviceLog.created_at.desc()
                    )
                    .first()
                )

                if last_same_incident:

                    save_incident = False

            log = DeviceLog(

                hostname=hostname,

                device_id=device_id,

                os=d.get("os"),

                ip=(
                    d.get("addresses")[0]
                    if d.get("addresses")
                    else "N/A"
                ),

                event=event,

                risk=risk,

                incident=(
                    incident
                    if save_incident
                    else "Sin incidentes"
                ),

                action=(
                    action
                    if save_incident
                    else "Sin acción"
                ),

                connected=d.get(
                    "connectedToControl"
                ),

                update_available=d.get(
                    "updateAvailable"
                ),

                authorized=d.get(
                    "authorized"
                ),

                hour=hour,

                created_at=datetime.now()

            )

            should_save = True


            if latest_log:

                elapsed = (
                    datetime.now()
                    - latest_log.created_at
                )


                if (
                    event in [
                        "connected",
                        "disconnected"
                    ]

                    and latest_log.event == event

                    and elapsed < timedelta(minutes=1)
                ):

                    should_save = False

                elif (
                    latest_log.event == event

                    and latest_log.incident == incident

                    and latest_log.connected ==
                        d.get("connectedToControl")

                    and latest_log.authorized ==
                        d.get("authorized")

                    and latest_log.update_available ==
                        d.get("updateAvailable")
                ):

                    should_save = False

            if should_save:

                db.add(log)

            if hostname not in ACTION_EXCLUDED_DEVICES:

                if risk == "high":

                    expire_device(
                        device_id
                    )

        db.commit()


    except Exception as e:

        db.rollback()

        print(
            "ERROR en monitor_devices:",
            e
        )

        raise


    finally:

        db.close()

def start_scheduler():

    scheduler = BackgroundScheduler()

    scheduler.add_job(
        monitor_devices,
        "interval",
        seconds=10
    )

    scheduler.start()