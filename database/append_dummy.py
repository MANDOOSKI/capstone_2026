"""기존 행을 보존하며 덤프 데이터만 적재합니다. 기본 실행은 롤백 검증입니다."""
import argparse
import json
from pathlib import Path
import re
import sys

from psycopg import sql

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from config import connect  # noqa: E402
from security import check_password  # noqa: E402

# 같은 코드/이름의 기준 행은 덤프 값으로 덮어쓰지 않습니다.
BASELINES = {
    'log_type': ('name',),
    'event_type': ('name', 'log_type_code'),
    'detection_rule': ('name', 'detect_method', 'log_type_code', 'event_type_code'),
    'alert_policy': (),
    'system_setting': (),
    'service_status': ('name',),
}


def identifier_list(names):
    return sql.SQL(', ').join(map(sql.Identifier, names))


def read_dump():
    blocks = []
    lines = iter((ROOT / 'dummy_data/siem_dummy_20261116.sql').read_text(encoding='utf-8').splitlines(True))
    for line in lines:
        match = re.fullmatch(r'COPY public\.(\w+) \(([^)]+)\) FROM stdin;\n', line)
        if not match:
            continue
        body = []
        for row in lines:
            if row.rstrip('\r\n') == r'\.':
                break
            body.append(row)
        else:
            raise ValueError('COPY 데이터 끝 표시가 없습니다.')
        blocks.append((match[1], match[2].split(', '), ''.join(body)))
    if not blocks:
        raise ValueError('COPY 데이터가 없습니다.')
    return blocks


def counts(connection, tables):
    return {name: connection.execute(sql.SQL('SELECT count(*) AS n FROM public.{}').format(sql.Identifier(name))).fetchone()['n'] for name in tables}


def run(apply=False):
    stage = '연결'
    try:
        with connect() as connection:
            connection.execute('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE')
            connection.execute("SET LOCAL lock_timeout = '5s'")
            connection.execute("SET LOCAL statement_timeout = '60s'")
            connection.execute('SELECT pg_advisory_xact_lock(738261)')
            tables = [r['tablename'] for r in connection.execute("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")]
            # 감사 로그는 의도적으로 UPDATE 권한이 없어 INSERT용 잠금만 사용합니다.
            stage = '테이블 잠금'
            for name in tables:
                mode = 'ROW EXCLUSIVE' if name == 'admin_audit_log' else 'SHARE ROW EXCLUSIVE'
                connection.execute(sql.SQL('LOCK TABLE public.{} IN ' + mode + ' MODE').format(sql.Identifier(name)))
            before = counts(connection, tables)
            parents = {r['child']: r['parent'] for r in connection.execute("SELECT child.relname AS child, parent.relname AS parent FROM pg_inherits i JOIN pg_class child ON child.oid=i.inhrelid JOIN pg_class parent ON parent.oid=i.inhparent WHERE child.relnamespace='public'::regnamespace AND child.relkind='r'")}
            stages = {}
            columns = {}
            stage = 'COPY 자료형·NOT NULL·CHECK 검증'
            for source, names, body in read_dump():
                target = parents.get(source, source)
                if target not in tables:
                    raise ValueError(f'대상 테이블 없음: {source}')
                if target not in stages:
                    temp = 'dummy_' + target
                    connection.execute(sql.SQL('CREATE TEMP TABLE {} (LIKE public.{} INCLUDING CONSTRAINTS INCLUDING INDEXES)').format(sql.Identifier(temp), sql.Identifier(target)))
                    stages[target] = temp
                    columns[target] = names
                elif columns[target] != names:
                    raise ValueError(f'컬럼 불일치: {source}')
                with connection.cursor().copy(sql.SQL('COPY {} ({}) FROM STDIN').format(sql.Identifier(stages[target]), identifier_list(names))) as copy:
                    copy.write(body)
            stage = '관리자 bcrypt 검증'
            users = connection.execute('SELECT password_hash FROM dummy_admin_user').fetchall()
            if not users or not all(r['password_hash'].startswith(('$2a$', '$2b$', '$2y$')) and check_password('Siem!Test2026', r['password_hash']) for r in users):
                raise ValueError('더미 관리자 bcrypt 검증 실패')
            stage = '기존 행 충돌 검사'
            statements = {}
            overlap = {}
            for table, temp in stages.items():
                keys = [r['attname'] for r in connection.execute("SELECT a.attname FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(num,ord) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.num WHERE i.indrelid=%s::regclass AND i.indisprimary ORDER BY k.ord", ('public.' + table,))]
                if not keys:
                    raise ValueError(f'기본키 없음: {table}')
                join = sql.SQL(' AND ').join(sql.SQL('p.{} = d.{}').format(sql.Identifier(k), sql.Identifier(k)) for k in keys)
                rows = connection.execute(sql.SQL('SELECT to_jsonb(p) AS existing, to_jsonb(d) AS incoming FROM public.{} p JOIN {} d ON {}').format(sql.Identifier(table), sql.Identifier(temp), join)).fetchall()
                differences = set()
                for row in rows:
                    existing, incoming = row['existing'], row['incoming']
                    if table in BASELINES:
                        if any(existing[k] != incoming[k] for k in BASELINES[table]):
                            raise ValueError(f'기준 데이터 식별 충돌: {table}')
                    elif existing != incoming:
                        raise ValueError(f'기존 데이터와 내용이 다른 기본키 충돌: {table}')
                    differences.update(k for k in existing if existing[k] != incoming[k])
                overlap[table] = {'preserved': len(rows), 'different_columns': sorted(differences)}
                statements[table] = sql.SQL('INSERT INTO public.{} ({}) OVERRIDING SYSTEM VALUE SELECT {} FROM {} d WHERE NOT EXISTS (SELECT 1 FROM public.{} p WHERE {})').format(sql.Identifier(table), identifier_list(columns[table]), identifier_list(columns[table]), sql.Identifier(temp), sql.Identifier(table), join)
            dependencies = {name: set() for name in stages}
            for row in connection.execute("SELECT c.relname AS source, p.relname AS target FROM pg_constraint f JOIN pg_class c ON c.oid=f.conrelid JOIN pg_class p ON p.oid=f.confrelid WHERE f.contype='f' AND f.connamespace='public'::regnamespace"):
                if row['source'] in dependencies and row['target'] in stages:
                    dependencies[row['source']].add(row['target'])
            order = []
            while len(order) < len(stages):
                ready = sorted(name for name, deps in dependencies.items() if name not in order and deps <= set(order))
                if not ready:
                    raise ValueError('외래키 순환 의존성이 있습니다.')
                order.extend(ready)
            stage = '외래키·고유키·파티션 실제 적재 리허설'
            connection.execute('SAVEPOINT dummy_rehearsal')
            for table in order:
                connection.execute(statements[table])
            rehearsed = counts(connection, tables)
            connection.execute('ROLLBACK TO SAVEPOINT dummy_rehearsal')
            connection.execute('RELEASE SAVEPOINT dummy_rehearsal')
            if counts(connection, tables) != before:
                raise ValueError('리허설 롤백 후 건수가 다릅니다.')
            if apply:
                stage = '최종 적재'
                for table in order:
                    connection.execute(statements[table])
                after = counts(connection, tables)
                if after != rehearsed:
                    raise ValueError('리허설과 최종 건수 불일치')
                stage = '시퀀스 동기화'
                # setval은 롤백되지 않으므로 트랜잭션을 지원하는 RESTART를 사용합니다.
                for table, names in columns.items():
                    for name in names:
                        sequence = connection.execute('SELECT pg_get_serial_sequence(%s,%s) AS name', ('public.' + table, name)).fetchone()['name']
                        if not sequence or after[table] == before[table]:
                            continue
                        maximum = connection.execute(sql.SQL('SELECT max({}) AS n FROM public.{}').format(sql.Identifier(name), sql.Identifier(table))).fetchone()['n']
                        state = connection.execute(sql.SQL('SELECT last_value, is_called FROM {}').format(sql.Identifier(*sequence.split('.')))).fetchone()
                        next_value = max(maximum + 1, state['last_value'] + int(state['is_called']))
                        connection.execute(sql.SQL('ALTER SEQUENCE {} RESTART WITH {}').format(sql.Identifier(*sequence.split('.')), sql.Literal(next_value)))
            else:
                after = rehearsed
            result = {'mode': '적재 완료' if apply else '리허설 완료·롤백', 'server_version': connection.info.server_version, 'before': before, 'after': after, 'overlap': overlap, 'bcrypt_verified': len(users)}
            if not apply:
                connection.rollback()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        # DB 오류 DETAIL에는 실제 행/해시가 들어갈 수 있어 주 메시지만 기록합니다.
        message = getattr(getattr(error, 'diag', None), 'message_primary', None) or str(error)
        print(f'실패 단계: {stage}\n오류 ({type(error).__name__}): {message}\n전체 트랜잭션 ROLLBACK', file=sys.stderr)
        return 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='리허설 성공 후 실제 커밋')
    sys.exit(run(parser.parse_args().apply))
