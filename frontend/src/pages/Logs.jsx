import React, { useEffect, useState, useCallback, useRef } from 'react';
import { Link } from 'react-router-dom';
import { UploadCloud, FileText, CheckCircle2, AlertCircle, RefreshCw } from 'lucide-react';
import API from '../services/api';
import { PageHeader, Empty, Spinner, Pagination, fmtTime } from '../components/ui';

const PER_PAGE = 25;

function Uploader({ onDone }) {
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const input = useRef(null);

  const upload = async () => {
    if (!file) return;
    setBusy(true);
    setResult(null);
    const form = new FormData();
    form.append('file', file);
    try {
      const res = await API.post('/logs/upload', form, { headers: { 'Content-Type': 'multipart/form-data' } });
      setResult(res.data);
      setFile(null);
      onDone();
    } catch (err) {
      setResult({ error: err.response?.data?.detail || 'Upload failed.' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card card-pad space-y-4">
      <div
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => { e.preventDefault(); setDragging(false); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); }}
        onClick={() => input.current?.click()}
        className={`flex cursor-pointer flex-col items-center gap-3 rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors ${
          dragging ? 'border-accent bg-accent/5' : 'border-line hover:border-faint'
        }`}
      >
        <div className="rounded-full bg-accent/10 p-3 text-accent"><UploadCloud className="h-6 w-6" /></div>
        <div>
          <p className="text-sm font-medium">{file ? file.name : 'Drop a log file here, or click to choose one'}</p>
          <p className="mt-1 text-xs text-muted">auth.log, syslog, Apache access.log, Windows event text or JSON lines</p>
        </div>
        <input ref={input} type="file" className="hidden" onChange={(e) => e.target.files[0] && setFile(e.target.files[0])} />
      </div>

      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-muted">Each file is parsed, checked by every detection rule, and stored.</p>
        <button className="btn-primary" disabled={!file || busy} onClick={upload}>{busy ? 'Analyzing…' : 'Upload and analyze'}</button>
      </div>

      {result && (result.error ? (
        <div className="flex items-center gap-2 rounded-lg bg-crit/10 px-3 py-2 text-sm text-crit">
          <AlertCircle className="h-4 w-4" /> {result.error}
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg bg-ok/10 px-4 py-3 text-sm">
          <span className="flex items-center gap-2 font-medium text-ok"><CheckCircle2 className="h-4 w-4" /> {result.filename}</span>
          <span><strong className="tabular-nums">{result.parsed}</strong> <span className="text-muted">events</span></span>
          <span><strong className="tabular-nums">{result.alerts}</strong> <span className="text-muted">alerts</span></span>
          <span><strong className="tabular-nums">{result.severity_breakdown?.critical ?? 0}</strong> <span className="text-muted">critical</span></span>
          <span className="text-muted">format: {result.log_type}</span>
          {result.alerts > 0 && <Link to="/alerts" className="font-medium text-accent hover:underline">View alerts →</Link>}
        </div>
      ))}
    </div>
  );
}

export default function Logs() {
  const [page, setPage] = useState(1);
  const [data, setData] = useState(null);

  const fetchLogs = useCallback(async () => {
    try {
      setData((await API.get('/logs', { params: { page, per_page: PER_PAGE } })).data);
    } catch (err) {
      console.error(err);
    }
  }, [page]);

  useEffect(() => { fetchLogs(); }, [fetchLogs]);

  return (
    <>
      <PageHeader title="Logs" subtitle="Upload log files for analysis and browse every stored event." />
      <Uploader onDone={fetchLogs} />

      <div className="card overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4">
          <h2 className="section-title">Stored events</h2>
          <button className="btn-icon" onClick={fetchLogs} title="Refresh"><RefreshCw className="h-4 w-4" /></button>
        </div>
        {!data ? (
          <Spinner />
        ) : data.logs.length === 0 ? (
          <Empty icon={FileText} title="No events stored yet">Upload a file above, or load the demo logs from the dashboard.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="table-head border-t">
                  <th className="px-4 py-3 font-medium">Source</th>
                  <th className="px-4 py-3 font-medium">Event</th>
                  <th className="hidden px-4 py-3 font-medium md:table-cell">Time</th>
                  <th className="px-4 py-3 font-medium">Log line</th>
                </tr>
              </thead>
              <tbody>
                {data.logs.map((log) => (
                  <tr key={log.id} className="table-row">
                    <td className="whitespace-nowrap px-4 py-2.5 font-medium">{log.filename}</td>
                    <td className="px-4 py-2.5"><span className="chip bg-subtle text-muted">{log.event_type}</span></td>
                    <td className="hidden whitespace-nowrap px-4 py-2.5 text-xs text-muted md:table-cell">{fmtTime(log.timestamp)}</td>
                    <td className="max-w-md truncate px-4 py-2.5 font-mono text-xs text-muted" title={log.raw_log}>{log.raw_log}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && data.total > 0 && (
          <Pagination page={page} totalPages={Math.ceil(data.total / PER_PAGE)} total={data.total.toLocaleString()} noun="events" onPage={setPage} />
        )}
      </div>
    </>
  );
}
