import React, { useEffect, useState, useCallback } from 'react';
import { FileText, Globe, Download, BarChart3 } from 'lucide-react';
import API from '../services/api';
import { PageHeader, Empty, Spinner, saveBlob } from '../components/ui';

const KINDS = [
  { type: 'PDF', icon: FileText, title: 'PDF summary', text: 'A printable report for managers: key numbers, top attackers, MITRE ATT&CK techniques and recommended actions.' },
  { type: 'HTML', icon: Globe, title: 'HTML report', text: 'A web page for analysts with every alert, its severity and the raw evidence.' },
];

export default function Reports() {
  const [reports, setReports] = useState(null);
  const [generating, setGenerating] = useState(null);

  const fetchReports = useCallback(async () => {
    try {
      setReports((await API.get('/reports')).data);
    } catch (err) {
      console.error(err);
      setReports([]);
    }
  }, []);
  useEffect(() => { fetchReports(); }, [fetchReports]);

  const generate = async (type) => {
    setGenerating(type);
    try {
      await API.post('/reports/generate', { report_type: type });
      await fetchReports();
    } finally {
      setGenerating(null);
    }
  };

  const download = async (report) => {
    const res = await API.get(report.download_url.replace(/^\/api/, ''), { responseType: 'blob' });
    saveBlob(res.data, report.filename);
  };

  return (
    <>
      <PageHeader title="Reports" subtitle="Turn the current alerts into a report you can share." />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {KINDS.map(({ type, icon: Icon, title, text }) => (
          <div key={type} className="card card-pad flex flex-col gap-4">
            <div className="flex items-center gap-3">
              <div className="grid h-10 w-10 place-items-center rounded-xl bg-accent/10 text-accent"><Icon className="h-5 w-5" /></div>
              <h2 className="font-semibold">{title}</h2>
            </div>
            <p className="flex-1 text-sm text-muted">{text}</p>
            <button className="btn-primary self-start" disabled={!!generating} onClick={() => generate(type)}>
              {generating === type ? 'Generating…' : `Generate ${type}`}
            </button>
          </div>
        ))}
      </div>

      <div className="card overflow-hidden">
        <div className="px-5 py-4"><h2 className="section-title">Generated reports</h2></div>
        {!reports ? <Spinner /> : reports.length === 0 ? (
          <Empty icon={BarChart3} title="No reports yet">Generate one above and it will appear here.</Empty>
        ) : (
          <ul className="divide-y divide-line border-t border-line">
            {reports.map((r) => (
              <li key={r.id} className="flex items-center gap-3 px-5 py-3">
                <span className="chip bg-subtle text-muted">{r.report_type}</span>
                <span className="min-w-0 flex-1 truncate text-sm font-medium">{r.filename}</span>
                <span className="hidden text-xs text-faint sm:inline">{new Date(r.generated_at).toLocaleString()}</span>
                <button className="btn-ghost btn-sm" onClick={() => download(r)}><Download className="h-4 w-4" /> Download</button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
