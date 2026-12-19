import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuth } from '../services/authContext';
import AuthShell, { Field } from '../components/AuthShell';
import { useDemo } from '../services/demo';

export default function Login() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const { login, loading } = useAuth();
  const navigate = useNavigate();
  const demo = useDemo();

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    const res = await login(username, password);
    if (res.success) navigate('/');
    else setError(res.message);
  };

  return (
    <AuthShell title="Welcome back" subtitle="Sign in to your security dashboard.">
      <form onSubmit={submit} className="space-y-4">
        {error && <div className="rounded-lg bg-crit/10 px-3 py-2 text-sm text-crit">{error}</div>}
        <Field label="Username" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required autoFocus />
        <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        <button type="submit" disabled={loading} className="btn-primary h-10 w-full">
          {loading ? 'Signing in…' : 'Sign in'}
        </button>
        {demo?.enabled && (
          <button type="button" className="btn-secondary h-10 w-full"
                  onClick={() => { setUsername(demo.username); setPassword(demo.password); }}>
            Use demo account
          </button>
        )}
      </form>
      {demo?.enabled ? (
        <div className="rounded-lg bg-subtle px-3 py-2.5 text-sm text-muted">
          <span className="font-medium text-fg">Public demo.</span> Sign in with the demo account, then launch an
          attack from the dashboard. Data resets every {demo.reset_hours} hours.
        </div>
      ) : (
        <p className="text-sm text-muted">
          New here? <Link to="/register" className="font-medium text-accent hover:underline">Create an account</Link>
        </p>
      )}
    </AuthShell>
  );
}
