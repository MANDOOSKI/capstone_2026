import React, { useState, useEffect } from 'react';
import './App.css';

export default function App() {
  const [rawLogs, setRawLogs] = useState([]);
  const [normEvents, setNormEvents] = useState([]);
  const [threats, setThreats] = useState([]);
  
  // 입력 및 검색 상태
  const [logType, setLogType] = useState('SSH');
  const [sourceHost, setSourceHost] = useState('web-server-01');
  const [rawMessage, setRawMessage] = useState('');
  const [searchFilter, setSearchFilter] = useState('');

  const [searchIp, setSearchIp] = useState('192.168.1.55');
  const [correlationSummary, setCorrelationSummary] = useState([]);

  const loadData = async () => {
    try {
      const r1 = await fetch('http://localhost:5000/api/logs/raw').then(res => res.json());
      const r2 = await fetch('http://localhost:5000/api/logs/normalized').then(res => res.json());
      const r3 = await fetch('http://localhost:5000/api/analysis/threats').then(res => res.json());
      setRawLogs(r1);
      setNormEvents(r2);
      setThreats(r3);
    } catch (err) {
      console.error('데이터 통신 실패:', err);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleIngest = async (e) => {
    e.preventDefault();
    if (!rawMessage) return alert('로그 메시지를 입력하세요.');
    await fetch('http://localhost:5000/api/logs/raw', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ log_type: logType, source_host: sourceHost, raw_message: rawMessage })
    });
    setRawMessage('');
    loadData();
  };

  const handleCorrelate = async () => {
    const res = await fetch(`http://localhost:5000/api/analysis/correlate?source_ip=${encodeURIComponent(searchIp)}`);
    const data = await res.json();
    setCorrelationSummary(data.summary || []);
  };

  const handleOverride = async (threatId, newSeverity) => {
    const reqRes = await fetch('http://localhost:5000/api/analysis/severity-override', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ threat_id: threatId, requested_severity: newSeverity, reason: '분석가 대시보드 수동 변경' })
    }).then(res => res.json());

    await fetch(`http://localhost:5000/api/analysis/severity-override/${reqRes.override_id}/approve`, { method: 'POST' });
    alert('위험 등급이 재정의되었습니다.');
    loadData();
  };

  const handleStatusChange = async (threatId, newStatus) => {
    await fetch(`http://localhost:5000/api/analysis/threats/${threatId}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: newStatus })
    });
    loadData();
  };

  // 검색 필터 적용된 이벤트 목록
  const filteredEvents = normEvents.filter(ev => 
    ev.event_type.toLowerCase().includes(searchFilter.toLowerCase()) ||
    (ev.source_ip && ev.source_ip.includes(searchFilter)) ||
    ev.host_name.toLowerCase().includes(searchFilter.toLowerCase())
  );

  return (
    <div style={{ display: 'flex', minHeight: '100vh', width: '100vw', background: '#f4f6f9', fontFamily: 'Pretendard, sans-serif', color: '#191f28' }}>
      
      {/* 사이드바 */}
      <aside style={{ width: '240px', flexShrink: 0, background: '#ffffff', borderRight: '1px solid #e5e8eb', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', padding: '22px 16px', height: '100vh', position: 'sticky', top: 0 }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', paddingBottom: '20px', borderBottom: '1px solid #e5e8eb' }}>
            <div style={{ width: '34px', height: '34px', borderRadius: '10px', background: '#3b5bdb', color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: '800' }}>경</div>
            <div>
              <div style={{ fontWeight: '700', fontSize: '15px' }}>경보기</div>
              <div style={{ fontSize: '10px', color: '#6b7684' }}>SECURITY OPERATIONS</div>
            </div>
          </div>
          <div style={{ marginTop: '20px' }}>
            <div style={{ fontSize: '11px', fontWeight: '600', color: '#6b7684', padding: '0 10px 8px' }}>워크스페이스</div>
            <div style={{ background: '#edf2ff', color: '#3b5bdb', padding: '11px 12px', borderRadius: '10px', fontSize: '14px', fontWeight: '700' }}>
              보안 대시보드
            </div>
          </div>
        </div>
        <div style={{ borderTop: '1px solid #e5e8eb', paddingTop: '16px', fontSize: '12px', color: '#6b7684' }}>
          <div>보안 연결 활성화됨</div>
          <div style={{ fontWeight: '700', color: '#191f28', marginTop: '4px' }}>관리자 (ADMIN)</div>
        </div>
      </aside>

      {/* 메인 컨텐츠 */}
      <main style={{ flex: 1, minWidth: 0, padding: '32px', boxSizing: 'border-box' }}>
        
        <div style={{ fontSize: '13px', color: '#6b7684', marginBottom: '12px' }}>
          워크스페이스 &nbsp;/&nbsp; <strong style={{ color: '#191f28' }}>보안 대시보드</strong>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '24px' }}>
          <div>
            <h1 style={{ fontSize: '24px', fontWeight: '800', margin: '0 0 6px' }}>통합 보안 관제 대시보드</h1>
            <p style={{ fontSize: '13px', color: '#6b7684', margin: 0 }}>실시간 로그 수집, 정규화, 위협 탐지 및 등급 관리 현황입니다.</p>
          </div>
          <button onClick={loadData} style={{ background: '#fff', border: '1px solid #e5e8eb', padding: '8px 14px', borderRadius: '8px', fontWeight: '600', cursor: 'pointer' }}>
            새로고침
          </button>
        </div>

        {/* 4열 KPI 카드 */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px', marginBottom: '24px' }}>
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <div style={{ fontSize: '13px', color: '#6b7684', marginBottom: '12px' }}>수집된 원본 로그</div>
            <div style={{ fontSize: '28px', fontWeight: '800' }}>{rawLogs.length} <span style={{ fontSize: '14px', color: '#6b7684' }}>건</span></div>
          </div>
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <div style={{ fontSize: '13px', color: '#6b7684', marginBottom: '12px' }}>정규화 완료 이벤트</div>
            <div style={{ fontSize: '28px', fontWeight: '800', color: '#3b5bdb' }}>{normEvents.length} <span style={{ fontSize: '14px', color: '#6b7684' }}>건</span></div>
          </div>
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <div style={{ fontSize: '13px', color: '#6b7684', marginBottom: '12px' }}>탐지된 위협</div>
            <div style={{ fontSize: '28px', fontWeight: '800', color: '#e03131' }}>{threats.length} <span style={{ fontSize: '14px', color: '#6b7684' }}>건</span></div>
          </div>
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <div style={{ fontSize: '13px', color: '#6b7684', marginBottom: '12px' }}>활성 수집 대상</div>
            <div style={{ fontSize: '28px', fontWeight: '800', color: '#12b886' }}>1 <span style={{ fontSize: '14px', color: '#6b7684' }}>개 호스트</span></div>
          </div>
        </div>

        {/* 로그 수집 폼 */}
        <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px', marginBottom: '24px' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '15px' }}>실시간 원본 로그 수집 및 파싱</h3>
          <form onSubmit={handleIngest} style={{ display: 'flex', gap: '8px' }}>
            <select value={logType} onChange={(e) => setLogType(e.target.value)} style={{ padding: '8px', borderRadius: '8px', border: '1px solid #e5e8eb' }}>
              <option value="SSH">SSH</option>
              <option value="WEB">WEB</option>
            </select>
            <input type="text" value={sourceHost} onChange={(e) => setSourceHost(e.target.value)} placeholder="호스트명" style={{ padding: '8px', width: '130px', borderRadius: '8px', border: '1px solid #e5e8eb' }} />
            <input type="text" value={rawMessage} onChange={(e) => setRawMessage(e.target.value)} placeholder="로그 메시지 입력 (예: Failed password for root from 192.168.1.55 port 22)" style={{ padding: '8px', flex: 1, borderRadius: '8px', border: '1px solid #e5e8eb' }} />
            <button type="submit" style={{ background: '#3b5bdb', color: '#fff', border: 'none', padding: '8px 16px', borderRadius: '8px', fontWeight: '600', cursor: 'pointer' }}>수집</button>
          </form>
        </div>

        {/* 하단 2단 그리드: 정규화 목록 & 위협 관리 */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px', marginBottom: '24px' }}>
          
          {/* 정규화 이벤트 테이블 + 검색 필터 */}
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
              <h3 style={{ margin: 0, fontSize: '16px' }}>정규화 완료 이벤트</h3>
              <input 
                type="text" 
                placeholder="이벤트/IP 검색" 
                value={searchFilter} 
                onChange={(e) => setSearchFilter(e.target.value)} 
                style={{ padding: '6px 10px', fontSize: '12px', borderRadius: '6px', border: '1px solid #e5e8eb', width: '140px' }}
              />
            </div>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #e5e8eb', color: '#6b7684', textAlign: 'left' }}>
                  <th style={{ padding: '10px 8px' }}>유형</th>
                  <th style={{ padding: '10px 8px' }}>위험도</th>
                  <th style={{ padding: '10px 8px' }}>출발지 IP</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.length === 0 ? (
                  <tr><td colSpan="3" style={{ padding: '20px', textAlign: 'center', color: '#6b7684' }}>일치하는 정규화 이벤트가 없습니다.</td></tr>
                ) : (
                  filteredEvents.map(ev => (
                    <tr key={ev.event_id} style={{ borderBottom: '1px solid #f1f3f5' }}>
                      <td style={{ padding: '10px 8px' }}><strong>{ev.event_type}</strong></td>
                      <td style={{ padding: '10px 8px' }}><span style={{ padding: '3px 8px', borderRadius: '6px', fontSize: '11px', fontWeight: '700', background: '#e6fcf5', color: '#0ca678' }}>{ev.severity}</span></td>
                      <td style={{ padding: '10px 8px' }}>{ev.source_ip || '-'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* 위협 등급 및 상태 관리 */}
          <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
            <h3 style={{ margin: '0 0 14px', fontSize: '16px' }}>위협 탐지 및 등급·상태 관리</h3>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #e5e8eb', color: '#6b7684', textAlign: 'left' }}>
                  <th style={{ padding: '10px 8px' }}>위협 요약</th>
                  <th style={{ padding: '10px 8px' }}>등급/상태</th>
                  <th style={{ padding: '10px 8px' }}>조치 / 등급 변경</th>
                </tr>
              </thead>
              <tbody>
                {threats.length === 0 ? (
                  <tr><td colSpan="3" style={{ padding: '20px', textAlign: 'center', color: '#6b7684' }}>등록된 위협 이벤트가 없습니다.</td></tr>
                ) : (
                  threats.map(t => (
                    <tr key={t.threat_id} style={{ borderBottom: '1px solid #f1f3f5' }}>
                      <td style={{ padding: '10px 8px' }}><strong>{t.title}</strong></td>
                      <td style={{ padding: '10px 8px' }}>
                        <span style={{ padding: '2px 6px', borderRadius: '4px', fontSize: '10px', fontWeight: '700', background: '#ffe3e3', color: '#e03131', marginRight: '4px' }}>{t.severity}</span>
                        <span style={{ fontSize: '11px', color: t.status === 'APPROVED' ? '#0ca678' : '#868e96' }}>{t.status || '미확인'}</span>
                      </td>
                      <td style={{ padding: '10px 8px' }}>
                        <select id={`sev-${t.threat_id}`} defaultValue={t.severity} style={{ padding: '3px', fontSize: '11px', marginRight: '4px' }}>
                          <option value="CRITICAL">CRITICAL</option>
                          <option value="HIGH">HIGH</option>
                          <option value="MEDIUM">MEDIUM</option>
                          <option value="LOW">LOW</option>
                        </select>
                        <button onClick={() => handleOverride(t.threat_id, document.getElementById(`sev-${t.threat_id}`).value)} style={{ padding: '3px 6px', fontSize: '11px', background: '#3b5bdb', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer', marginRight: '4px' }}>변경</button>
                        <button onClick={() => handleStatusChange(t.threat_id, t.status === 'APPROVED' ? 'PENDING' : 'APPROVED')} style={{ padding: '3px 6px', fontSize: '11px', background: '#868e96', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
                          {t.status === 'APPROVED' ? '취소' : '조치완료'}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

        </div>

        {/* 연관 이벤트 흐름 요약 */}
        <div style={{ background: '#fff', border: '1px solid #e5e8eb', borderRadius: '14px', padding: '20px' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '15px' }}>IP 기반 연관 이벤트 흐름 분석</h3>
          <div style={{ display: 'flex', gap: '8px', marginBottom: '12px' }}>
            <input type="text" value={searchIp} onChange={(e) => setSearchIp(e.target.value)} placeholder="출발지 IP 입력" style={{ padding: '8px', width: '200px', borderRadius: '8px', border: '1px solid #e5e8eb' }} />
            <button onClick={handleCorrelate} style={{ padding: '8px 16px', background: '#3b5bdb', color: '#fff', border: 'none', borderRadius: '8px', fontWeight: '600', cursor: 'pointer' }}>추적 분석</button>
          </div>
          <div style={{ background: '#f8f9fa', border: '1px solid #e5e8eb', borderRadius: '8px', padding: '14px', fontSize: '13px', lineHeight: '1.6' }}>
            {correlationSummary.length === 0 ? 'IP를 입력하고 [추적 분석]을 누르면 요약 흐름이 출력됩니다.' : correlationSummary.map((line, idx) => <div key={idx}>{line}</div>)}
          </div>
        </div>

      </main>
    </div>
  );
}