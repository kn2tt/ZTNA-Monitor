from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Query
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, JSONResponse

from sqlalchemy import func, case

from app.tailscale import get_devices
from app.database import engine, SessionLocal
from app.models import Base, DeviceLog
from app.monitor import start_scheduler


app = FastAPI()

INDICADORES_SEGURIDAD = [

    {
        "dimension": "Confidencialidad",
        "indicador": "Políticas de seguridad",
        "items": "1–5",
        "pretest": 20.00,
        "posttest": 40.00
    },

    {
        "dimension": "Confidencialidad",
        "indicador": "Control de accesos",
        "items": "6–13",
        "pretest": 37.50,
        "posttest": 87.50
    },

    {
        "dimension": "Confidencialidad",
        "indicador": "Criptografía",
        "items": "14–19",
        "pretest": 33.33,
        "posttest": 63.33
    },

    {
        "dimension": "Integridad",
        "indicador": "Gestión de activos",
        "items": "20–26",
        "pretest": 28.57,
        "posttest": 69.52
    },

    {
        "dimension": "Integridad",
        "indicador": "Seguridad de las comunicaciones",
        "items": "27–33",
        "pretest": 42.86,
        "posttest": 100.00
    },

    {
        "dimension": "Integridad",
        "indicador": "Gestión de incidentes en la seguridad de la información",
        "items": "34–39",
        "pretest": 36.67,
        "posttest": 63.33
    },

    {
        "dimension": "Disponibilidad",
        "indicador": "Gestión de la continuidad del negocio",
        "items": "40–46",
        "pretest": 11.43,
        "posttest": 27.62
    },

    {
        "dimension": "Disponibilidad",
        "indicador": "Seguridad física",
        "items": "47–52",
        "pretest": 2.22,
        "posttest": 60.00
    }

]

EXCLUDED_HOSTNAMES = {
    "servertztna"
}


def apply_security_filter(query):
    """
    Aplica el filtro de seguridad para excluir
    dispositivos de infraestructura.

    Los dispositivos excluidos siguen existiendo
    y pueden visualizarse en la tabla de dispositivos,
    pero sus eventos no forman parte del análisis
    de seguridad.
    """

    for hostname in EXCLUDED_HOSTNAMES:

        query = query.filter(
            DeviceLog.hostname != hostname
        )

    return query

start_scheduler()

Base.metadata.create_all(bind=engine)


BASE_DIR = Path(__file__).resolve().parent


templates = Jinja2Templates(
    directory=str(BASE_DIR / "templates")
)

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):

    devices = get_devices()

    db = SessionLocal()

    try:

        logs_query = (
            db.query(DeviceLog)
            .filter(DeviceLog.event.isnot(None))
            .filter(DeviceLog.event != "")
        )

        logs_query = apply_security_filter(logs_query)

        logs_raw = (
            logs_query
            .order_by(DeviceLog.created_at.desc())
            .limit(50)
            .all()
        )

        logs = [
            {
                "hostname": log.hostname,
                "event": log.event,
                "risk": log.risk,
                "created_at": (
                    log.created_at.strftime(
                        "%d/%m/%Y %H:%M:%S"
                    )
                    if log.created_at
                    else "N/A"
                )
            }
            for log in logs_raw
        ]

        incidents_query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.incident.isnot(None)
            )
            .filter(
                DeviceLog.incident != "Sin incidentes"
            )
        )

        incidents_query = apply_security_filter(
            incidents_query
        )

        recent_incidents = (
            incidents_query
            .order_by(DeviceLog.created_at.desc())
            .limit(5)
            .all()
        )

        total_devices = len(devices)


        online_devices = sum(
            1
            for device in devices
            if device.get("connectedToControl")
        )


        offline_devices = (
            total_devices - online_devices
        )

        incident_count_query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.incident.isnot(None)
            )
            .filter(
                DeviceLog.incident != "Sin incidentes"
            )
        )

        incident_count_query = apply_security_filter(
            incident_count_query
        )

        total_incidents = (
            incident_count_query.count()
        )

        expired_query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.action == "Sesión expirada"
            )
        )

        expired_query = apply_security_filter(
            expired_query
        )

        expired_sessions = (
            expired_query.count()
        )


    finally:

        db.close()

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "devices": devices,
            "logs": logs,

            "recent_incidents":
                recent_incidents,

            "total_devices":
                total_devices,

            "online_devices":
                online_devices,

            "offline_devices":
                offline_devices,

            "total_incidents":
                total_incidents,

            "expired_sessions":
                expired_sessions
        }
    )

@app.get("/api/stats")
def api_stats():

    devices = get_devices()

    db = SessionLocal()

    try:

        total_devices = len(devices)


        online_devices = sum(
            1
            for device in devices
            if device.get("connectedToControl")
        )

        incident_query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.incident.isnot(None)
            )
            .filter(
                DeviceLog.incident != "Sin incidentes"
            )
        )

        incident_query = apply_security_filter(
            incident_query
        )

        total_incidents = (
            incident_query.count()
        )

        expired_query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.action == "Sesión expirada"
            )
        )

        expired_query = apply_security_filter(
            expired_query
        )

        expired_sessions = (
            expired_query.count()
        )


    finally:

        db.close()


    return {
        "total_devices":
            total_devices,

        "online_devices":
            online_devices,

        "total_incidents":
            total_incidents,

        "expired_sessions":
            expired_sessions
    }

@app.get("/api/indicators")
def api_indicators():

    return {
        "variable": "Seguridad de la información",
        "indicadores": INDICADORES_SEGURIDAD
    }

@app.get("/api/logs")
def api_logs(
    page: int = Query(1, ge=1),
    hostname: Optional[str] = None
):

    PAGE_SIZE = 20

    db = SessionLocal()

    try:

        query = (
            db.query(DeviceLog)
            .filter(DeviceLog.event.isnot(None))
            .filter(DeviceLog.event != "")
        )

        # Excluir infraestructura
        query = apply_security_filter(query)


        if hostname:

            if hostname in EXCLUDED_HOSTNAMES:

                return {
                    "logs": [],
                    "total": 0,
                    "page": page,
                    "page_size": PAGE_SIZE
                }

            query = query.filter(
                DeviceLog.hostname == hostname
            )


        total = query.count()


        logs_raw = (
            query
            .order_by(
                DeviceLog.created_at.desc()
            )
            .offset(
                (page - 1) * PAGE_SIZE
            )
            .limit(PAGE_SIZE)
            .all()
        )


        logs = [
            {
                "hostname": log.hostname,
                "event": log.event,
                "risk": log.risk,
                "created_at": (
                    log.created_at.strftime(
                        "%d/%m/%Y %H:%M:%S"
                    )
                    if log.created_at
                    else "N/A"
                )
            }
            for log in logs_raw
        ]


        return {
            "logs": logs,
            "total": total,
            "page": page,
            "page_size": PAGE_SIZE
        }


    finally:

        db.close()

@app.get("/api/devices")
def api_devices():

    devices = get_devices()

    return JSONResponse(
        content=[
            {
                "hostname":
                    device.get("hostname"),

                "os":
                    device.get("os"),

                "ip":
                    (
                        device.get("addresses")[0]
                        if device.get("addresses")
                        else "N/A"
                    ),

                "connected":
                    device.get(
                        "connectedToControl"
                    ),

                "update":
                    device.get(
                        "updateAvailable"
                    )
            }

            for device in devices
        ]
    )

@app.get("/api/incidents")
def api_incidents(
    page: int = Query(1, ge=1),
    hostname: Optional[str] = None
):

    PAGE_SIZE = 10

    db = SessionLocal()

    try:

        query = (
            db.query(DeviceLog)
            .filter(
                DeviceLog.incident.isnot(None)
            )
            .filter(
                DeviceLog.incident != "Sin incidentes"
            )
        )

        query = apply_security_filter(
            query
        )

        if hostname:

            if hostname in EXCLUDED_HOSTNAMES:

                return {
                    "incidents": [],
                    "total": 0,
                    "page": page,
                    "page_size": PAGE_SIZE
                }

            query = query.filter(
                DeviceLog.hostname == hostname
            )


        total = query.count()


        incidents = (
            query
            .order_by(
                DeviceLog.created_at.desc()
            )
            .offset(
                (page - 1) * PAGE_SIZE
            )
            .limit(PAGE_SIZE)
            .all()
        )


        result = [
            {
                "hostname":
                    incident.hostname,

                "ip":
                    incident.ip,

                "incident":
                    incident.incident,

                "action":
                    incident.action,

                "created_at":
                    (
                        incident.created_at.strftime(
                            "%d/%m/%Y %H:%M:%S"
                        )
                        if incident.created_at
                        else "N/A"
                    )
            }

            for incident in incidents
        ]


        return {
            "incidents": result,
            "total": total,
            "page": page,
            "page_size": PAGE_SIZE
        }


    finally:

        db.close()

@app.get("/api/charts/security-history")
def api_security_history(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                func.date(
                    DeviceLog.created_at
                ).label("date"),

                func.count(
                    DeviceLog.id
                ).label("events"),

                func.sum(
                    case(
                        (
                            DeviceLog.incident.isnot(None)
                            & (
                                DeviceLog.incident
                                != "Sin incidentes"
                            ),
                            1
                        ),
                        else_=0
                    )
                ).label("incidents")
            )

            .filter(
                DeviceLog.created_at >= since
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(
                func.date(
                    DeviceLog.created_at
                )
            )
            .order_by(
                func.date(
                    DeviceLog.created_at
                )
            )
            .all()
        )


        return [
            {
                "date":
                    str(date),

                "events":
                    events or 0,

                "incidents":
                    incidents or 0
            }

            for date, events, incidents in data
        ]


    finally:

        db.close()


@app.get("/api/charts/risk-by-type")
def api_risk_by_type(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                DeviceLog.risk,
                func.count(DeviceLog.id)
            )

            .filter(
                DeviceLog.created_at >= since
            )

            .filter(
                DeviceLog.risk.isnot(None)
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(DeviceLog.risk)
            .all()
        )


        return [
            {
                "risk":
                    risk,

                "count":
                    count
            }

            for risk, count in data
        ]


    finally:

        db.close()


@app.get("/api/charts/events-by-type")
def api_events_by_type(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                DeviceLog.event,
                func.count(DeviceLog.id)
            )

            .filter(
                DeviceLog.created_at >= since
            )

            .filter(
                DeviceLog.event.isnot(None)
            )

            .filter(
                DeviceLog.event != ""
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(DeviceLog.event)
            .order_by(
                func.count(
                    DeviceLog.id
                ).desc()
            )
            .all()
        )


        return [
            {
                "event":
                    event,

                "count":
                    count
            }

            for event, count in data
        ]


    finally:

        db.close()


@app.get("/api/charts/incidents-by-type")
def api_incidents_by_type(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                DeviceLog.incident,
                func.count(DeviceLog.id)
            )

            .filter(
                DeviceLog.created_at >= since
            )

            .filter(
                DeviceLog.incident.isnot(None)
            )

            .filter(
                DeviceLog.incident
                != "Sin incidentes"
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(DeviceLog.incident)
            .order_by(
                func.count(
                    DeviceLog.id
                ).desc()
            )
            .all()
        )


        return [
            {
                "incident":
                    incident,

                "count":
                    count
            }

            for incident, count in data
        ]


    finally:

        db.close()

@app.get("/api/charts/incidents-by-device")
def api_incidents_by_device(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                DeviceLog.hostname,
                func.count(DeviceLog.id)
            )

            .filter(
                DeviceLog.created_at >= since
            )

            .filter(
                DeviceLog.incident.isnot(None)
            )

            .filter(
                DeviceLog.incident
                != "Sin incidentes"
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(
                DeviceLog.hostname
            )
            .order_by(
                func.count(
                    DeviceLog.id
                ).desc()
            )
            .all()
        )


        return [
            {
                "hostname":
                    hostname,

                "count":
                    count
            }

            for hostname, count in data
        ]


    finally:

        db.close()


@app.get("/api/charts/activity-by-hour")
def api_activity_by_hour(
    days: int = Query(7, ge=1, le=90)
):

    db = SessionLocal()

    try:

        since = (
            datetime.now()
            - timedelta(days=days)
        )


        query = (
            db.query(
                DeviceLog.hour,
                func.count(DeviceLog.id)
            )

            .filter(
                DeviceLog.created_at >= since
            )

            .filter(
                DeviceLog.hour.isnot(None)
            )
        )


        query = apply_security_filter(
            query
        )


        data = (
            query
            .group_by(
                DeviceLog.hour
            )
            .order_by(
                DeviceLog.hour
            )
            .all()
        )


        result = {
            hour: 0
            for hour in range(24)
        }


        for hour, count in data:

            result[int(hour)] = count


        return [
            {
                "hour":
                    hour,

                "count":
                    result[hour]
            }

            for hour in range(24)
        ]


    finally:

        db.close()