import { useEffect, useState } from 'react';
import API from './api';

// GET /api/demo is public: { enabled, username, password, reset_hours, scenarios }.
let cached = null;

export function useDemo() {
  const [demo, setDemo] = useState(cached);
  useEffect(() => {
    if (cached) return;
    API.get('/demo')
      .then((res) => { cached = res.data; setDemo(res.data); })
      .catch(() => { cached = { enabled: false }; setDemo(cached); });
  }, []);
  return demo;   // null while loading
}
