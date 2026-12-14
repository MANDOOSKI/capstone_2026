"""시스템 설정값 (TB_25 system_setting). 키-값을 읽어 SETTINGS_CACHE_SEC(.env) 초 동안 캐시한다.

값을 바꾼 뒤 최대 캐시 시간 동안은 이전 값이 쓰인다 (설계 결정 Q2).
"""
import logging
import threading
import time

from services.common import config_value

log = logging.getLogger(__name__)
_lock = threading.Lock()
_cache = {}
_loaded_at = None   # None = 아직 안 읽음. 0.0 이면 부팅 직후(monotonic < 캐시 시간)에 한 번도 읽지 않는다


def get(conn, key):
    """설정값 하나. 없는 키면 KeyError (초기값은 06_system_setting.sql 시드)."""
    global _cache, _loaded_at
    with _lock:
        if _loaded_at is None or time.monotonic() - _loaded_at > config_value('SETTINGS_CACHE_SEC'):
            rows = conn.execute('SELECT setting_key, setting_value FROM system_setting').fetchall()
            _cache = {r['setting_key']: r['setting_value'] for r in rows}
            _loaded_at = time.monotonic()
        return _cache[key]


def get_int(conn, key, default):
    """보안점검(설정 형식 오류): 정수 설정. 없거나 정수가 아니면 경고를 남기고 default (매 실행이 멈추지 않게)."""
    try:
        return int(get(conn, key))
    except (KeyError, ValueError, TypeError):
        log.warning("설정 %s 가 없거나 정수가 아님 → 기본값 %s 사용", key, default)
        return default


def clear_cache():
    """설정 변경 직후(영역 8)나 테스트에서 바로 반영할 때."""
    global _loaded_at
    with _lock:
        _loaded_at = None
