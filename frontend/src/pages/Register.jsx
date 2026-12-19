import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuth } from '../services/authContext';
import AuthShell, { Field } from '../components/AuthShell';

export default function Register() {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const { register, loading } = useAuth();
  const navigate = useNavigate();

  const submit = async (e) => {
    e.preventDefault();
    setError('');
    const res = await register(username, email, password);
    if (res.success) navigate('/');
    else setError(typeof res.message === 'string' ? res.message : 'Registration failed.');
  };

  return (
    <AuthShell title="Create your account" subtitle="New accounts start with the Analyst role. Passwords need at least 8 characters.">
      <form onSubmit={submit} className="space-y-4">
        {error && <div className="rounded-lg bg-crit/10 px-3 py-2 text-sm text-crit">{error}</div>}
        <Field label="Username" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required autoFocus minLength={3} maxLength={50} />
        <Field label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required />
        <Field label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required minLength={8} />
        <button type="submit" disabled={loading} className="btn-primary h-10 w-full">
          {loading ? 'Creating account…' : 'Create account'}
        </button>
      </form>
      <p className="text-sm text-muted">
        Already have an account? <Link to="/login" className="font-medium text-accent hover:underline">Sign in</Link>
      </p>
    </AuthShell>
  );
}
