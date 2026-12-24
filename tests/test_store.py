import json
import logging
import zlib
from datetime import UTC, datetime, timedelta

import pytest

from kube_tower import store as store_module
from kube_tower.config import Settings
from kube_tower.models import ImageRef, ImageReport, Snapshot, Status, Usage
from kube_tower.scanner import Scanner
from kube_tower.store import MemorySnapshotStore, RedisSnapshotStore, redis_store


class FakeRedis:
    def __init__(self):
        self.data: dict[str, bytes] = {}
        self.fail_reads = self.fail_writes = 0
        self.writes = 0

    def get(self, key):
        if self.fail_reads:
            self.fail_reads -= 1
            raise ConnectionError("connection refused")
        return self.data.get(key)

    def set(self, key, value):
        if self.fail_writes:
            self.fail_writes -= 1
            raise ConnectionError("connection refused")
        self.writes += 1
        self.data[key] = value


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(store_module, "LOAD_WAIT", 0)


def _snapshot(tag="1.25"):
    report = ImageReport(ImageRef("docker.io", "library/nginx", tag), [Usage("c1", "Pod", "default", "web", "nginx")])
    report.status = Status.OUTDATED
    return Snapshot(images=[report], finished_at=datetime.now(UTC))


def _stored(fake, key="kube-tower:snapshot"):
    return Snapshot.from_dict(json.loads(zlib.decompress(fake.data[key])))


def test_memory_store():
    store = MemorySnapshotStore()
    snap = _snapshot()
    store.set(snap)
    store.changed()
    store.load()
    assert store.get() is snap


def test_redis_store_writes_and_reads_back(caplog):
    caplog.set_level(logging.INFO)
    fake = FakeRedis()
    store = RedisSnapshotStore(fake, "kube-tower:snapshot")
    store.load()
    assert store.get().finished_at is None and "no snapshot in Redis" in caplog.text
    store.set(_snapshot())
    assert store.flush(5)
    assert str(_stored(fake).images[0].image) == "docker.io/library/nginx:1.25"
    store.get().images[0].latest_tag = "1.27"  # changed in place, e.g. by a rescan
    store.changed()
    assert store.flush(5)
    assert _stored(fake).images[0].latest_tag == "1.27"

    again = RedisSnapshotStore(fake, "kube-tower:snapshot")  # a standby
    assert again.get().images == []  # read when it becomes the active controller only
    again.load()
    assert again.get().images[0].latest_tag == "1.27"
    assert "snapshot read from Redis: 1 images and 0 charts" in caplog.text


def test_redis_store_keeps_the_last_version_only():
    fake = FakeRedis()
    store = RedisSnapshotStore(fake, "k")
    for tag in ("1", "2", "3", "4"):
        store.set(_snapshot(tag))
    assert store.flush(5)
    assert _stored(fake, "k").images[0].image.tag == "4"
    assert fake.writes <= 4


def test_redis_store_survives_errors(monkeypatch, caplog):
    monkeypatch.setattr(store_module, "RETRY", 0.01)
    fake = FakeRedis()
    fake.fail_reads = 1
    store = RedisSnapshotStore(fake, "k")
    store.load()
    assert store.get().images == [] and "cannot read the snapshot from Redis" in caplog.text
    fake.fail_writes = 2
    store.set(_snapshot())
    assert store.flush(5)
    assert "cannot write the snapshot to Redis" in caplog.text
    assert _stored(fake, "k").images

    fake.data["k"] = b"not a snapshot"
    store = RedisSnapshotStore(fake, "k")
    store.load()
    assert store.get().images == []
    assert "cannot decode the snapshot" in caplog.text


def test_redis_store_waits_for_redis_then_keeps_the_snapshot_in_memory(caplog):
    """The active controller losing its Lease in an outage (API and DNS down) and taking it again keeps its
    snapshot when Redis does not answer yet, or lost its data (pod replaced), and writes it back."""
    fake = FakeRedis()
    store = RedisSnapshotStore(fake, "k")
    fake.fail_reads = 2  # Redis back at the third try
    store.set(_snapshot())
    assert store.flush(5)
    store.load()
    assert store.get().images and "try 2 of 6 again" in caplog.text

    fake.fail_reads = store_module.LOAD_TRIES  # Redis still down
    store.load()
    assert store.get().images and "keeping the one in memory" in caplog.text

    fake.data.clear()  # Redis restarted without its data
    store.load()
    assert store.get().images and "writing it again" in caplog.text
    assert store.flush(5) and _stored(fake, "k").images

    older = _snapshot("1.0")
    older.finished_at = store.get().finished_at - timedelta(hours=1)
    fake.data["k"] = zlib.compress(json.dumps(older.to_dict()).encode())
    store.load()
    assert store.get().images[0].image.tag == "1.25" and "older than the one in memory" in caplog.text


def test_flush_times_out_while_redis_is_down(monkeypatch):
    monkeypatch.setattr(store_module, "RETRY", 0.01)
    fake = FakeRedis()
    fake.fail_writes = 10**9
    store = RedisSnapshotStore(fake, "k")
    store.set(_snapshot())
    assert not store.flush(0.05)


def test_redis_store_from_settings(monkeypatch):
    seen = {}

    def from_url(url, **options):
        seen.update(url=url, **options)
        return FakeRedis()

    monkeypatch.setattr(store_module.redis.Redis, "from_url", staticmethod(from_url))
    settings = Settings()
    settings.redis.url = "redis://valkey:6379/0"
    store = redis_store(settings)
    assert isinstance(store, RedisSnapshotStore) and store.key == "kube-tower:snapshot"
    assert seen["url"] == "redis://valkey:6379/0" and "password" not in seen
    monkeypatch.setenv("KUBE_TOWER_REDIS_PASSWORD", "pw")
    redis_store(settings)
    assert seen["password"] == "pw"


async def test_scanner_waits_for_a_recent_stored_snapshot(monkeypatch):
    settings = Settings()
    settings.refresh_interval = 3600
    snap = _snapshot()
    snap.finished_at = datetime.now(UTC) - timedelta(minutes=10)
    scanner = Scanner(settings, store=MemorySnapshotStore(snap))
    slept = []

    async def sleep(seconds):
        slept.append(seconds)
        raise RuntimeError("stop")

    monkeypatch.setattr("kube_tower.scanner.asyncio.sleep", sleep)
    with pytest.raises(RuntimeError):
        await scanner.run_forever()
    assert 2900 < slept[0] <= 3000  # the scan waits for the rest of the interval

    snap.finished_at = datetime.now(UTC) - timedelta(hours=2)  # too old: scanned at once
    scans = []

    async def scan():
        scans.append(True)
        return True

    scanner._safe_scan = scan
    slept.clear()
    with pytest.raises(RuntimeError):
        await scanner.run_forever()
    assert scans and slept == [3600]


def test_changes_in_place_reach_the_store():
    class Recording(MemorySnapshotStore):
        calls = 0

        def changed(self):
            self.calls += 1

    store = Recording()
    scanner = Scanner(Settings(), store=store)
    revision = scanner.revision
    scanner._changed()
    assert store.calls == 1 and scanner.revision == revision + 1


def test_controller_uses_redis_when_configured(monkeypatch):
    from kube_tower.main import create_app

    monkeypatch.setattr(store_module.redis.Redis, "from_url", staticmethod(lambda url, **options: FakeRedis()))
    monkeypatch.setenv("KUBE_TOWER_REDIS_URL", "redis://valkey:6379/0")
    monkeypatch.setenv("KUBE_TOWER_CONFIG", "/nonexistent")
    from kube_tower.config import load_settings

    settings = load_settings()
    assert settings.redis.url == "redis://valkey:6379/0"
    app = create_app(settings, background=False)
    assert isinstance(app.state.scanner.store, RedisSnapshotStore)


async def test_scanner_resumes_the_unfinished_vulnerability_scan_of_a_stored_snapshot(monkeypatch):
    """A controller stopped during the Trivy phase stored a snapshot whose images without a Trivy Operator
    report have no vulnerability report: the next controller scans them at once, not after refreshInterval."""
    settings = Settings()
    settings.refresh_interval = 3600
    snap = _snapshot()
    snap.finished_at = datetime.now(UTC) - timedelta(minutes=10)
    scanner = Scanner(settings, store=MemorySnapshotStore(snap))
    scanned = []

    async def scan_vulnerabilities(s):
        scanned.append(s)
        s.vulnerabilities_finished_at = datetime.now(UTC)

    async def sleep(seconds):
        raise RuntimeError("stop")

    monkeypatch.setattr(scanner, "_scan_vulnerabilities", scan_vulnerabilities)
    monkeypatch.setattr("kube_tower.scanner.asyncio.sleep", sleep)
    with pytest.raises(RuntimeError, match="stop"):
        await scanner.run_forever()
    assert scanned == [snap] and not scanner.running and snap.vulnerabilities_resumed

    scanned.clear()  # stopped again during the resumed phase: not resumed a second time (no restart loop)
    snap.vulnerabilities_finished_at = None
    with pytest.raises(RuntimeError, match="stop"):
        await scanner.run_forever()
    assert scanned == []
    snap.vulnerabilities_resumed = False
    snap.vulnerabilities_finished_at = datetime.now(UTC)

    scanned.clear()  # finished: not scanned again before the next scan
    with pytest.raises(RuntimeError, match="stop"):
        await scanner.run_forever()
    assert scanned == []


async def test_failed_vulnerability_phase_gives_the_images_the_reason(monkeypatch):
    settings = Settings()
    snap = _snapshot()
    scanner = Scanner(settings, store=MemorySnapshotStore(snap))

    async def broken(s):
        raise RuntimeError("trivy pod gone")

    monkeypatch.setattr(scanner, "_scan_vulnerabilities", broken)
    with pytest.raises(RuntimeError):
        await scanner._vulnerability_phase(snap)
    v = snap.images[0].vulnerabilities
    assert v.source == "trivy" and v.message == "vulnerability scan interrupted: trivy pod gone"
    assert snap.errors == [
        "vulnerability scan interrupted: trivy pod gone (1 image(s) not scanned, see the Vulnerabilities page)"
    ]
    assert scanner.failed_items()[1] == snap.images  # retried by "Retry what failed"
    assert not scanner.running and snap.vulnerabilities_finished_at is None
