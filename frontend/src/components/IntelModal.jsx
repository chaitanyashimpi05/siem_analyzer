import React, { useState, useCallback } from 'react';
import API from '../services/api';
import { Modal, Spinner } from './ui';

const REPUTATION = {
  MALICIOUS: 'bg-crit/10 text-crit',
  SUSPICIOUS: 'bg-high/15 text-fg',
  CLEAN: 'bg-ok/10 text-ok',
};

// const { inspect, modal } = useIntel();  …  <button onClick={() => inspect(ip)}>  …  {modal}
export function useIntel() {
  const [ip, setIp] = useState(null);
  const [data, setData] = useState(null);

  const inspect = useCallback(async (address) => {
    if (!address || address === 'N/A') return;
    setIp(address);
    setData(null);
    try {
      const res = await API.get(`/intel/${encodeURIComponent(address)}`);
      setData(res.data);
    } catch (err) {
      setData({ error: err.response?.data?.detail || 'Threat intel lookup failed.' });
    }
  }, []);

  const modal = <IntelModal ip={ip} data={data} onClose={() => setIp(null)} />;
  return { inspect, modal };
}

function Row({ label, children }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2.5 text-sm">
      <span className="text-muted">{label}</span>
      <span className="truncate text-right font-medium">{children}</span>
    </div>
  );
}

export default function IntelModal({ ip, data, onClose }) {
  return (
    <Modal open={!!ip} onClose={onClose} title={<>Threat intel · <span className="font-mono">{ip}</span></>} width="max-w-md">
      {!data ? (
        <Spinner label="Looking up…" />
      ) : data.error ? (
        <p className="py-6 text-center text-sm text-crit">{data.error}</p>
      ) : (
        <div className="space-y-4">
          <div className="flex items-center gap-2">
            <span className={`chip text-xs ${REPUTATION[data.reputation] || 'bg-subtle text-muted'}`}>{data.reputation}</span>
            <span className="text-sm text-muted">reputation</span>
          </div>
          <div className="divide-y divide-line">
            <Row label="Country">{data.country || 'Unknown'}</Row>
            <Row label="Network (ASN)"><span className="font-mono text-xs">{data.asn || 'N/A'}</span></Row>
            <Row label="ISP">{data.isp || 'N/A'}</Row>
            {data.vt_malicious != null && (
              <Row label="VirusTotal">{data.vt_malicious} malicious · {data.vt_suspicious} suspicious</Row>
            )}
          </div>
          {data.malicious_score != null && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-sm">
                <span className="text-muted">AbuseIPDB confidence ({data.abuse_reports ?? 0} reports)</span>
                <span className="font-medium">{data.malicious_score}%</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-subtle">
                <div className="h-full rounded-full bg-crit" style={{ width: `${data.malicious_score}%` }} />
              </div>
            </div>
          )}
          <p className="text-xs text-faint">
            {data.is_internal
              ? 'Private or internal address: no external lookup was made.'
              : `Sources: ${data.sources?.length ? data.sources.join(', ') : 'none answered'}`}
            {data.errors?.length > 0 && <span className="mt-1 block">{data.errors.join(' · ')}</span>}
          </p>
        </div>
      )}
    </Modal>
  );
}
