from sqlalchemy import Column
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy import DateTime
from sqlalchemy import Boolean

from datetime import datetime, timezone

from app.database import Base


class DeviceLog(Base):

    __tablename__ = "device_logs"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    hostname = Column(String)

    device_id = Column(String)

    os = Column(String)

    ip = Column(String)

    event = Column(String)

    risk = Column(String)

    incident = Column(String)

    action = Column(String)

    connected = Column(Boolean)

    update_available = Column(Boolean)

    authorized = Column(Boolean)

    hour = Column(Integer)

    created_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )