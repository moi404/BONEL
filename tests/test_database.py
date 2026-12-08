import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database import models  # noqa: F401
from backend.database.base import Base
from backend.database.repositories import get_scan, list_scans, save_scan


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = Session()
    try:
        yield session
    finally:
        session.close()


def test_save_scan_persists_relations(db_session, sample_scan_result):
    saved = save_scan(db_session, sample_scan_result)

    assert saved.id == 1
    assert saved.target == "192.168.1.0/24"
    assert saved.hosts_up == 2
    assert saved.open_services == 2
    assert saved.ai_status == "ok"
    assert len(saved.hosts) == 2

    services = [svc for host in saved.hosts for svc in host.services]
    assert {svc.port for svc in services} == {22, 3306, 445}

    ssh = next(svc for svc in services if svc.port == 22)
    assert ssh.product == "OpenSSH"
    assert "openbsd" in (ssh.cpes or "")


def test_get_and_list_scans(db_session, sample_scan_result):
    save_scan(db_session, sample_scan_result)

    found = get_scan(db_session, 1)
    assert found is not None
    assert found.hosts[0].ip == "192.168.1.10"

    scans = list_scans(db_session, limit=10)
    assert [scan.id for scan in scans] == [1]


def test_get_missing_scan_returns_none(db_session):
    assert get_scan(db_session, 999) is None
