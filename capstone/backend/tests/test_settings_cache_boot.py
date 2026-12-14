"""부팅 직후(monotonic 이 캐시 시간보다 작을 때)에도 설정을 처음 한 번은 DB 에서 읽어야 한다."""
from services import settings


def test_first_read_right_after_boot(db, monkeypatch):
    monkeypatch.setattr(settings.time, 'monotonic', lambda: 1.0)   # 부팅 1초 뒤
    settings.clear_cache()
    try:
        assert settings.get(db, 'auth.password_min_length')
    finally:
        settings.clear_cache()
