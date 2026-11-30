import sys

import pytest
from werkzeug.middleware.proxy_fix import ProxyFix

import wsgi
from services.rules import dangerous_regex


def test_proxyfix_trusts_one_hop():
    p = wsgi.app.wsgi_app
    assert isinstance(p, ProxyFix)
    seen = {}

    def inner(environ, start_response):
        seen.update(ip=environ["REMOTE_ADDR"], scheme=environ["wsgi.url_scheme"])
        start_response("200 OK", [])
        return []

    # 운영 앱에 라우트를 추가하지 않고 같은 설정의 ProxyFix 로 환경 변환만 확인
    ProxyFix(inner, x_for=p.x_for, x_proto=p.x_proto)(
        {"REMOTE_ADDR": "127.0.0.1", "HTTP_X_FORWARDED_FOR": "203.0.113.9",
         "HTTP_X_FORWARDED_PROTO": "https", "wsgi.url_scheme": "http"},
        lambda *a: None)
    assert seen == {"ip": "203.0.113.9", "scheme": "https"}
    # 클라이언트가 위조한 앞쪽 값은 무시(1단만 신뢰)
    ProxyFix(inner, x_for=p.x_for)(
        {"REMOTE_ADDR": "127.0.0.1", "HTTP_X_FORWARDED_FOR": "6.6.6.6, 203.0.113.9",
         "wsgi.url_scheme": "http"}, lambda *a: None)
    assert seen["ip"] == "203.0.113.9"


@pytest.mark.skipif(sys.version_info < (3, 11), reason="atomic group needs 3.11+")
def test_atomic_group_flagged_dangerous():
    assert dangerous_regex("(?>(a+)+b)")
