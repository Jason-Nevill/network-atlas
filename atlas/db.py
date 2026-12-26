"""The database: SQLite through SQLAlchemy. One file, no server."""
from sqlalchemy import JSON, Boolean, Float, ForeignKey, Index, Integer, String, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

SCHEMA_VERSION = 2


class Base(DeclarativeBase):
    pass


class Device(Base):
    """A device keeps its row, its history and what the user said about it when its address changes."""
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    is_randomized_mac: Mapped[bool] = mapped_column(Boolean, default=False)
    vendor: Mapped[str] = mapped_column(String(120), default="")
    ip: Mapped[str | None] = mapped_column(String(45), unique=True)     # the current IPv4 address
    network: Mapped[str | None] = mapped_column(String(43))
    names: Mapped[dict] = mapped_column(JSON, default=dict)              # source -> name
    # what the classifier says
    category: Mapped[str] = mapped_column(String(40), default="Unknown")
    kind: Mapped[str] = mapped_column(String(20), default="generic")
    brand: Mapped[str] = mapped_column(String(60), default="")
    model: Mapped[str] = mapped_column(String(60), default="")
    os: Mapped[str] = mapped_column(String(80), default="")
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(1000), default="")
    evidence: Mapped[list] = mapped_column(JSON, default=list)
    os_guess: Mapped[str] = mapped_column(String(120), default="")       # as nmap puts it
    services: Mapped[list] = mapped_column(JSON, default=list)           # announced by mDNS and UPnP
    facts: Mapped[dict] = mapped_column(JSON, default=dict)
    role: Mapped[str] = mapped_column(String(10), default="")
    # what the user says; it wins
    label: Mapped[str | None] = mapped_column(String(60))
    user_kind: Mapped[str | None] = mapped_column(String(20))
    notes: Mapped[str] = mapped_column(String(500), default="")
    known: Mapped[bool] = mapped_column(Boolean, default=False)
    critical: Mapped[bool] = mapped_column(Boolean, default=False)
    hidden: Mapped[bool] = mapped_column(Boolean, default=False)
    # where it is connected
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    parent_by: Mapped[str] = mapped_column(String(20), default="")       # user, guest, snmp, controller
    parent_port: Mapped[str] = mapped_column(String(60), default="")
    guest_key: Mapped[str | None] = mapped_column(String(120), unique=True)
    guest_type: Mapped[str] = mapped_column(String(10), default="")
    # state
    status: Mapped[str] = mapped_column(String(8), default="up")         # up, warn, down, off
    fails: Mapped[int] = mapped_column(Integer, default=0)
    ms: Mapped[float | None] = mapped_column(Float)
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float | None] = mapped_column(Float)
    changed: Mapped[float | None] = mapped_column(Float)
    since: Mapped[float | None] = mapped_column(Float)                    # at this address without a break
    fingerprinted: Mapped[float | None] = mapped_column(Float)            # last nmap run
    fingerprint: Mapped[str] = mapped_column(String(400), default="")     # what the device looked like then


class Address(Base):
    """Which hardware address had which IP address, and when. IPv4 and IPv6."""
    __tablename__ = "addresses"
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), primary_key=True, default="")
    version: Mapped[int] = mapped_column(Integer, default=4)
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)


class Port(Base):
    __tablename__ = "ports"
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    number: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(40), default="")
    product: Mapped[str] = mapped_column(String(120), default="")
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)


class Sample(Base):
    """One check of one device."""
    __tablename__ = "samples"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    at: Mapped[float] = mapped_column(Float, index=True)
    up: Mapped[bool] = mapped_column(Boolean)
    ms: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (Index("samples_device_at", "device_id", "at"),)


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[float] = mapped_column(Float, index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    level: Mapped[str] = mapped_column(String(8))                         # new, info, good, warn, bad
    text: Mapped[str] = mapped_column(String(300))


class Interface(Base):
    """A network port of a device that counts its traffic, or the total of a guest or a flow source."""
    __tablename__ = "interfaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(10))                       # snmp, guest, local, flow
    name: Mapped[str] = mapped_column(String(60))
    speed: Mapped[float | None] = mapped_column(Float)                    # bits per second
    up: Mapped[bool] = mapped_column(Boolean, default=True)
    rx_count: Mapped[float | None] = mapped_column(Float)
    tx_count: Mapped[float | None] = mapped_column(Float)
    counted: Mapped[float | None] = mapped_column(Float)
    rx: Mapped[float | None] = mapped_column(Float)                       # bits per second
    tx: Mapped[float | None] = mapped_column(Float)
    __table_args__ = (Index("interfaces_key", "device_id", "source", "name", unique=True),)


class Traffic(Base):
    __tablename__ = "traffic"
    id: Mapped[int] = mapped_column(primary_key=True)
    interface_id: Mapped[int] = mapped_column(ForeignKey("interfaces.id", ondelete="CASCADE"))
    at: Mapped[float] = mapped_column(Float, index=True)
    rx: Mapped[float] = mapped_column(Float)
    tx: Mapped[float] = mapped_column(Float)
    __table_args__ = (Index("traffic_interface_at", "interface_id", "at"),)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    started: Mapped[float] = mapped_column(Float)
    finished: Mapped[float | None] = mapped_column(Float)
    trigger: Mapped[str] = mapped_column(String(10))                      # schedule, user
    found: Mapped[int] = mapped_column(Integer, default=0)
    new: Mapped[int] = mapped_column(Integer, default=0)
    problems: Mapped[list] = mapped_column(JSON, default=list)


class Fact(Base):
    __tablename__ = "facts"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[str] = mapped_column(String(400))


def connect(path):
    """An engine and a session factory for the file."""
    engine = create_engine(f"sqlite:///{path}", connect_args={"timeout": 20, "check_same_thread": False})

    @event.listens_for(engine, "connect")
    def prepare(connection, _record):
        for line in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL", "PRAGMA foreign_keys=ON"):
            connection.execute(line)

    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)
