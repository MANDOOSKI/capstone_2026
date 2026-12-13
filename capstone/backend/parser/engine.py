"""파싱 엔진 (순수 함수 · DB 없음). 원문 1건 → 정규화 이벤트 dict 또는 ParseFail.

규칙 적용 방식 (parse_rule):
  1. Syslog 헤더(RFC5424 · RFC3164, PRI 생략 가능)를 코드에서 먼저 읽어 time · host · program · pid · pri 를 얻는다.
  2. 대상 규칙 (원문 다른 곳에 끼워 넣은 문자열로 이벤트를 위조하지 못하게):
     - 헤더가 있으면 program 이 program_pattern 에 fullmatch 하는 규칙만, 헤더 뒤 본문에 적용
     - 헤더가 없으면(업로드 파일 등) program_pattern 이 NULL 인 규칙만, 원문 전체에 적용
     활성 규칙을 priority 오름차순으로 match_pattern 을 본문 시작에 고정(re.match)해 대 보고, 처음 맞은 규칙만 적용.
     매칭은 본문 앞 match_max 글자 안에서만 한다 (정규식 비용 상한).
  3. extract_pattern(역시 본문 시작 고정)의 named group → 필드. 맞지 않으면 MISSING_FIELD.
     - group 'time' 은 발생 시각 (없으면 헤더 시각). time_format 이 있으면 그 형식, 'EPOCH' 는 유닉스 초.
     - field_mapping {"group": "표준컬럼"} 으로 source_ip · dest_ip · dest_port · user_account · host_name 에 넣는다.
       매핑되지 않은 group 은 extra. host_name 은 매핑이 없으면 헤더 호스트.
     - field_mapping 지시어: "_kv": "<group>"  → 그 group 을 key=value 목록으로 풀어 필드로 추가
                            "_event_type": "siren_{event}" → event_type_code 가 NULL 인 규칙의 유형을 필드 값으로 만든다
  4. log_type_code 는 event_type.log_type_code 를 따른다 (수집 대상 유형과 무관).
"""
import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone

from services.common import REGEX_ERRORS, admin_regex, timed  # Q19 a: 관리자 정규식 실행 시간 제한

log = logging.getLogger(__name__)

# Syslog 헤더 (프로토콜 형식 상수). RFC5424 를 먼저 시도
_TS3164 = r'[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}'
_TSISO = r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})'
HEADERS = [
    re.compile(r'^<(?P<pri>\d{1,3})>1 (?P<time>' + _TSISO + r'|-) (?P<host>\S{1,255}) (?P<program>\S{1,48}) '
               r'(?P<pid>\S{1,128}) (?P<msgid>\S{1,32}) (?:-|\[[^\n]*?\])(?: |$)'),
    re.compile(r'^(?:<(?P<pri>\d{1,3})>)?(?P<time>' + _TS3164 + r'|' + _TSISO + r') (?P<host>[^\s\[\]]{1,255}) '
               r'(?P<program>[^\s:\[]{1,64})(?:\[(?P<pid>[^\]\s]{1,16})\])?: ?'),
]

STD_FIELDS = ('source_ip', 'dest_ip', 'dest_port', 'user_account', 'host_name')
IP_FIELDS = ('source_ip', 'dest_ip')
TEXT_MAX = 100  # user_account · host_name VARCHAR(100)
REASON_MAX = 200  # parse_result.fail_reason VARCHAR(200)
KV = re.compile(r'([a-z_]{1,40})=(?:"((?:[^"\\]|\\.){0,4096})"|(\S{0,4096}))')
KV_MAX_PAIRS = 64  # key=value 쌍 상한 (자체 기록 키는 10개 안팎). 비용 상한
EMPTY = ('', '-')
# SIEM 자체 기록 규칙의 category. 원문(syslog · 업로드) 경로에서는 쓰지 않는다 — 누구나 127.0.0.1:5514 로
# 'siren' 줄을 보낼 수 있으므로. siren_* 이벤트는 parser.selfwatch 가 DB(login_history · admin_audit_log)에서 만든다.
SELF_CATEGORY = 'SIEM_AUDIT'
SELF_EVENT_PREFIX = 'siren_'
TRUNCATED_KEY = {'user_account': 'user_truncated', 'host_name': 'host_truncated'}


class ParseFail(Exception):
    def __init__(self, code, detail, rule=None):
        super().__init__(f'{code}: {detail}')
        self.code, self.rule = code, rule
        self.reason = f'{code}: {detail}'[:REASON_MAX]


class Rule:
    __slots__ = ('id', 'name', 'category', 'event_type_code', 'time_format', 'program', 'match', 'extract', 'mapping',
                 'kv', 'template')

    def __init__(self, row):
        self.id, self.name = row['parse_rule_id'], row['name']
        self.event_type_code, self.time_format = row['event_type_code'], row['time_format']
        self.category = row.get('category')
        program = row.get('program_pattern')
        self.program = admin_regex(program) if program else None  # None = 헤더 없는 원문 전용
        self.match = admin_regex(row['match_pattern'])
        self.extract = admin_regex(row['extract_pattern'])
        m = dict(row['field_mapping'] or {})
        self.kv, self.template = m.pop('_kv', None), m.pop('_event_type', None)
        bad = [v for v in m.values() if v not in STD_FIELDS]
        if bad:
            raise ValueError(f'field_mapping 대상은 {", ".join(STD_FIELDS)} 중 하나: {bad}')
        self.mapping = m


def compile_rules(rows):
    """parse_rule 행 목록(priority 순) → (Rule 목록, [(규칙명, 오류)]). 잘못된 규칙은 건너뛴다.

    Q19 a: 관리자 패턴은 regex 모듈로 컴파일하고 parse(regex_timeout=) 으로 실행 시간을 제한한다.
    """
    rules, errors = [], []
    for r in rows:
        try:
            rules.append(Rule(r))
        except (*REGEX_ERRORS, ValueError, TypeError) as e:
            errors.append((r['name'], str(e)))
    return rules, errors


def split_header(raw):
    """(헤더 dict, 본문). 헤더가 없으면 ({}, 원문)."""
    for h in HEADERS:
        m = h.match(raw)
        if m:
            return {k: v for k, v in m.groupdict().items() if v not in (None, '-')}, raw[m.end():]
    return {}, raw


def parse_header(raw):
    return split_header(raw)[0]


def parse_kv(text):
    """'event=login_failed user=admin summary="a \\"b\\""' → dict. 값의 \\x 는 x 로."""
    out = {}
    for i, m in enumerate(KV.finditer(text or '')):
        if i >= KV_MAX_PAIRS:
            break
        quoted = m.group(2)
        if quoted is None:
            out[m.group(1)] = m.group(3)
        else:
            out[m.group(1)] = re.sub(r'\\(.)', r'\1', quoted) if '\\' in quoted else quoted
    return out


def _with_year(value, fmt, received_at, tz):
    """연도 없는 형식: received_at(tz 기준) 연도의 전년 · 올해 · 다음 해 중 수신 시각과 가장 가까운 것.

    단 수신 시각보다 하루 넘게 미래인 후보는 뺀다 (11월에 올린 1월 로그가 다음 해로 가지 않게).
    연말 경계(수신 12-31 23:59:59, 원문 Jan  1 00:00:30)는 31초 미래라 다음 해가 된다.
    그 해에 없는 날짜(윤일 Feb 29 등)인 후보는 제외. 셋 다 안 되면 ValueError.
    """
    year = received_at.astimezone(tz).year
    candidates = []
    for y in (year - 1, year, year + 1):
        try:
            t = datetime.strptime(f'{y} {value}', '%Y ' + fmt)
        except ValueError:
            continue
        candidates.append(t if t.tzinfo else t.replace(tzinfo=tz))
    if not candidates:
        raise ValueError(f'시각 해석 실패: {value[:40]}')
    not_future = [t for t in candidates if t <= received_at + timedelta(days=1)] or candidates
    return min(not_future, key=lambda t: abs(t - received_at))


def _iso(value):
    v = value.replace('Z', '+00:00')
    v = re.sub(r'\.(\d+)', lambda m: '.' + (m.group(1) + '000000')[:6], v, count=1)  # 3.10 은 3 · 6자리만
    return datetime.fromisoformat(v)


AUTO_FORMATS = ('%d/%b/%Y:%H:%M:%S %z',)  # 웹 접근 로그 [29/Nov/2026:22:14:35 +0900]


def parse_time(value, fmt, received_at, tz):
    """발생 시각 문자열 → aware datetime. 실패는 ValueError."""
    value = value.strip()
    if fmt == 'EPOCH':
        return datetime.fromtimestamp(float(value), timezone.utc)
    if fmt:
        if '%Y' in fmt or '%y' in fmt:
            t = datetime.strptime(value, fmt)
            return t if t.tzinfo else t.replace(tzinfo=tz)
        return _with_year(value, fmt, received_at, tz)
    if re.match(r'\d{4}-\d{2}-\d{2}T', value):
        t = _iso(value)
        return t if t.tzinfo else t.replace(tzinfo=tz)
    if re.match(_TS3164 + '$', value):
        return _with_year(value, '%b %d %H:%M:%S', received_at, tz)
    for f in AUTO_FORMATS:
        try:
            return datetime.strptime(value, f)
        except ValueError:
            pass
    raise ValueError(f'알 수 없는 시각 형식: {value[:40]}')


def _std_value(col, value, extra, group):
    """표준 컬럼 값 검증. IP 형식 오류 · 포트 정수 변환 실패는 NULL + extra 에 원값."""
    if col in IP_FIELDS:
        try:
            a = ipaddress.ip_address(value.split('%')[0])
            return str(a.ipv4_mapped or a) if a.version == 6 else str(a)
        except ValueError:
            extra[group] = value
            return None
    if col == 'dest_port':
        try:
            port = int(value)
            if 0 <= port <= 65535:
                return port
        except ValueError:
            pass
        extra[group] = value
        return None
    if len(value) > TEXT_MAX:
        extra[TRUNCATED_KEY[col]] = True  # 저장 길이(VARCHAR(100))를 넘는 값은 자르고 잘렸다는 사실만 남긴다
    return value[:TEXT_MAX]


def parse(raw, received_at, rules, event_types, tz, skew_warn_sec, match_max=None, trust_time=False,
          self_sender=False, regex_timeout=None):
    """원문 1건 파싱. event_types: {event_type_code: log_type_code}. match_max: 매칭할 본문 앞 글자 수(None = 전체).

    발생 시각은 extract_pattern 의 time 그룹 또는 Syslog 헤더에서만 (kv 의 time= 등은 extra 로만).
    |발생 - 수신| > skew_warn_sec 이면 extra.time_skew_sec 를 남기고, 시각 위조 방지를 위해 event_time 을
    수신 시각으로 바꾸고 원문 시각은 extra.claimed_time 에 둔다. trust_time=True(파일 업로드 = 과거 로그 분석)면
    원문 시각을 그대로 쓴다.
    category SELF_CATEGORY(SIEM 자체 기록) 규칙은 시도하지 않는다. self_sender 는 예전 호출과의 호환용이며 무시한다.

    regex_timeout(초, parse.regex_timeout_ms): 관리자 정규식 1회 실행 시간 상한. program · match 가 넘으면 그 규칙은
    불일치(다음 규칙 · 일반 규칙으로), extract 가 넘으면 ParseFail('REGEX_TIMEOUT').

    성공: {'rule', 'event_time', 'event_type_code', 'log_type_code', 표준 컬럼..., 'extra', 'header'}
    실패: ParseFail(code, detail, rule)
    """
    def hit(rule, fn, text):  # Q19 a: 시간 초과 = 이 규칙 불일치
        try:
            return timed(fn, text, regex_timeout)
        except TimeoutError:
            log.warning("파싱 규칙 #%s '%s' 정규식 실행 시간 초과 — 불일치로 처리", rule.id, rule.name)
            return None

    header, body = split_header(raw)
    if match_max is not None:
        body = body[:match_max]
    if header:
        program = header.get('program', '')
        candidates = (r for r in rules if r.program is not None and hit(r, r.program.fullmatch, program))
    else:
        candidates = (r for r in rules if r.program is None)
    candidates = (r for r in candidates if r.category != SELF_CATEGORY)
    rule = next((r for r in candidates if hit(r, r.match.match, body)), None)
    if rule is None:
        raise ParseFail('NO_MATCHING_RULE', '일치하는 파싱 규칙이 없고 Syslog 형식도 아닙니다.')
    try:
        m = timed(rule.extract.match, body, regex_timeout)
    except TimeoutError:
        raise ParseFail('REGEX_TIMEOUT', f"'{rule.name}' 필드 추출 패턴 실행 시간 초과", rule) from None
    if m is None:
        raise ParseFail('MISSING_FIELD', f"'{rule.name}' 필드 추출 패턴이 맞지 않습니다.", rule)

    fields = {k: v for k, v in m.groupdict().items() if v is not None and v not in EMPTY}
    time_text = fields.pop('time', None)  # kv 를 풀기 전에: kv 의 time= 은 시각 결정에 쓰지 않는다
    repeat = fields.get('repeat')         # 반복 횟수도 extract_pattern group 에서 온 것만 (kv 의 repeat= 는 제외)
    if rule.kv:
        for k, v in parse_kv(fields.pop(rule.kv, '')).items():
            if v not in EMPTY:
                fields.setdefault(k, v)

    event_type = rule.event_type_code
    if event_type is None:
        try:
            event_type = (rule.template or '{event_type}').format_map(fields)
        except (KeyError, ValueError, IndexError) as e:
            raise ParseFail('MISSING_FIELD', f"'{rule.name}' 이벤트 유형 필드 없음: {e}", rule) from None
    if event_type not in event_types:
        raise ParseFail('BAD_EVENT_TYPE', f"'{rule.name}' 없는 이벤트 유형: {event_type[:50]}", rule)
    if event_type.startswith(SELF_EVENT_PREFIX):
        # SIEM 자체 기록(siren_*)은 parser.selfwatch 가 DB 에서만 만든다. 원문 경로(누구나 보낼 수 있음)에서는 위조로 본다
        raise ParseFail('BAD_EVENT_TYPE', f"'{rule.name}' SIEM 자체 기록 유형은 원문에서 만들 수 없음: {event_type[:50]}", rule)

    fmt = rule.time_format if time_text is not None else None
    time_text = time_text if time_text is not None else header.get('time')
    if time_text is None:
        raise ParseFail('TIME_FORMAT', f"'{rule.name}' 발생 시각이 없습니다.", rule)
    try:
        event_time = parse_time(time_text, fmt, received_at, tz)
    except (ValueError, OverflowError, OSError) as e:
        raise ParseFail('TIME_FORMAT', f"'{rule.name}' {e}", rule) from None

    out = {c: None for c in STD_FIELDS}
    extra = {}
    for group, value in fields.items():
        col = rule.mapping.get(group)
        if col is None:
            extra[group] = value
        elif out[col] is None:
            out[col] = _std_value(col, value, extra, group)
    if out['host_name'] is None and header.get('host'):
        out['host_name'] = header['host'][:TEXT_MAX]
    for k in ('program', 'pid'):
        if k in header:
            extra.setdefault(k, header[k])
    if repeat is not None and repeat.isdigit():
        extra['repeat'] = int(repeat)  # int 인 repeat 만 이벤트 여러 건으로 펼친다 (parser.__main__.expand_repeat)

    skew = int((event_time - received_at).total_seconds())
    if abs(skew) > skew_warn_sec:
        extra['time_skew_sec'] = skew
        if not trust_time:
            extra['claimed_time'] = event_time.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
            event_time = received_at

    return out | {'rule': rule, 'event_time': event_time.astimezone(timezone.utc), 'event_type_code': event_type,
                  'log_type_code': event_types[event_type], 'extra': extra, 'header': header}
