from datetime import datetime, timedelta

from app.models import DeviceLog


AUTH_WINDOW_MINUTES = 10
LOGIN_THRESHOLD = 3
LOGOUT_THRESHOLD = 2


def detect_auth_attack(db, device_id, current_event):

    # Solo evaluar cuando ocurre un nuevo login
    if current_event != "login":
        return False

    time_limit = datetime.now() - timedelta(minutes=AUTH_WINDOW_MINUTES)

    logs = (
        db.query(DeviceLog)
        .filter(DeviceLog.device_id == device_id)
        .filter(DeviceLog.created_at >= time_limit)
        .order_by(DeviceLog.created_at.asc())
        .all()
    )

    login_count = 1
    logout_count = 0

    for log in logs:

        if log.event == "login":
            login_count += 1

        elif log.event == "logout":
            logout_count += 1

    return (
        login_count >= LOGIN_THRESHOLD
        and logout_count >= LOGOUT_THRESHOLD
    )