"""시스템 설정값 (TB_25 system_setting). 키-값을 읽어 SETTINGS_CACHE_SEC(.env) 초 동안 캐시한다.

값을 바꾼 뒤 최대 캐시 시간 동안은 이전 값이 쓰인다 (설계 결정 Q2).
"""
import threading
import time

from services.common import config_value

_lock = threading.Lock()
_cache = {}
_loaded_at = 0.0


def get(conn, key):
    """설정값 하나. 없는 키면 KeyError (초기값은 06_system_setting.sql 시드)."""
    global _cache, _loaded_at
    with _lock:
        if time.monotonic() - _loaded_at > config_value('SETTINGS_CACHE_SEC'):
            rows = conn.execute('SELECT setting_key, setting_value FROM system_setting').fetchall()
            _cache = {r['setting_key']: r['setting_value'] for r in rows}
            _loaded_at = time.monotonic()
        return _cache[key]


def clear_cache():
    """설정 변경 직후(영역 8)나 테스트에서 바로 반영할 때."""
    global _loaded_at
    with _lock:
        _loaded_at = 0.0
