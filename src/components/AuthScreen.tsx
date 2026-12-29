import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Loader2, Shield } from 'lucide-react';
import type { AuthSessionResponse } from '../../shared/types';
import { loginAccount, registerAccount } from '../lib/api';

interface AuthScreenProps {
  authProvider: 'supabase' | 'local';
  onAuthenticated: (session: AuthSessionResponse) => void;
}

export function AuthScreen({ authProvider, onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  const switchMode = (nextMode: 'login' | 'register') => {
    setMode(nextMode);
    setError(null);
    setInfoMessage(null);
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setInfoMessage(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Enter a valid email address.');
      return;
    }
    if (mode === 'register' && fullName.trim().length < 2) {
      setError('Enter your full name (at least 2 characters).');
      return;
    }
    if (mode === 'register' && password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (mode === 'login' && !password) {
      setError('Enter your password.');
      return;
    }

    setSubmitting(true);
    try {
      const session =
        mode === 'register'
          ? await registerAccount({ fullName: fullName.trim(), email: trimmedEmail, password })
          : await loginAccount({ email: trimmedEmail, password });

      if (session.requiresEmailConfirmation || !session.token) {
        setInfoMessage(
          session.message ||
            'Account created. Please confirm your email before signing in.'
        );
        setMode('login');
        setPassword('');
        return;
      }

      onAuthenticated(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed. Please try again.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50">
      <div className="mx-auto grid min-h-screen max-w-6xl grid-cols-1 items-stretch lg:grid-cols-12">
        {/* Left editorial overview */}
        <section className="flex flex-col justify-between px-6 py-10 sm:px-10 lg:col-span-6 lg:py-16 lg:pr-14">
          <div className="flex items-center gap-2.5 text-slate-900">
            <Shield className="h-5 w-5 shrink-0" aria-hidden="true" />
            <span className="text-lg font-bold tracking-tight whitespace-nowrap">
              LinkGuard
            </span>
          </div>

          <div className="my-12 max-w-lg lg:my-0">
            <h1 className="text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl [text-wrap:balance]">
              Inspect suspicious URLs before anyone opens them.
            </h1>
            <p className="mt-4 text-base leading-relaxed text-slate-600">
              LinkGuard evaluates link structure, transport security, domain spoofing,
              and phishing indicators without fetching untrusted pages—then saves every
              report to your private scan history.
            </p>

            <dl className="mt-10 divide-y divide-slate-200 border-t border-b border-slate-200">
              <div className="py-4">
                <dt className="text-sm font-semibold text-slate-900">
                  12 structural security checks
                </dt>
                <dd className="mt-1 text-sm text-slate-600">
                  Detects HTTP transport, raw IP hosts, punycode lookalikes, embedded credentials,
                  shorteners, high-risk TLDs, and executable download paths.
                </dd>
              </div>
              <div className="py-4">
                <dt className="text-sm font-semibold text-slate-900">
                  Transparent risk scoring
                </dt>
                <dd className="mt-1 text-sm text-slate-600">
                  Assigns a 0–100 score and clear Low, Medium, High, or Critical rating with
                  actionable safety recommendations.
                </dd>
              </div>
              <div className="py-4">
                <dt className="text-sm font-semibold text-slate-900">
                  Private account history
                </dt>
                <dd className="mt-1 text-sm text-slate-600">
                  Every scan record is tied exclusively to your signed-in account so you can
                  search, revisit, or remove past reports anytime.
                </dd>
              </div>
            </dl>
          </div>

          <p className="text-xs text-slate-500">
            Static link inspection only · Submitted URLs are never visited or executed
          </p>
        </section>

        {/* Right authentication card */}
        <section className="flex items-center justify-center px-6 pb-12 sm:px-10 lg:col-span-6 lg:py-16">
          <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-8">
            <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1">
              <button
                type="button"
                onClick={() => switchMode('login')}
                className={`flex-1 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                  mode === 'login'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Sign in
              </button>
              <button
                type="button"
                onClick={() => switchMode('register')}
                className={`flex-1 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                  mode === 'register'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Create account
              </button>
            </div>

            <div className="mt-6">
              <h2 className="text-xl font-semibold tracking-tight text-slate-900">
                {mode === 'login' ? 'Welcome back' : 'Create your account'}
              </h2>
              <p className="mt-1 text-sm text-slate-600">
                {mode === 'login'
                  ? 'Sign in to access your URL analyzer and saved scan history.'
                  : 'Register to run URL security scans and save results privately.'}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="mt-5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800"
              >
                {error}
              </div>
            )}

            {infoMessage && (
              <div
                role="status"
                className="mt-5 rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-800"
              >
                {infoMessage}
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-6 space-y-4" noValidate>
              {mode === 'register' && (
                <div>
                  <label
                    htmlFor="auth-name"
                    className="block text-sm font-medium text-slate-700"
                  >
                    Full name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    autoComplete="name"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>
              )}

              <div>
                <label
                  htmlFor="auth-email"
                  className="block text-sm font-medium text-slate-700"
                >
                  Email address
                </label>
                <input
                  id="auth-email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div>
                <label
                  htmlFor="auth-password"
                  className="block text-sm font-medium text-slate-700"
                >
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'register' ? 'At least 8 characters' : 'Enter password'}
                    className="block w-full rounded-lg border border-slate-300 bg-white py-2.5 pr-10 pl-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 hover:text-slate-800 focus-visible:outline-none"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2 disabled:opacity-60"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                <span>{mode === 'login' ? 'Sign in' : 'Create account'}</span>
              </button>
            </form>

            <p className="mt-6 border-t border-slate-100 pt-4 text-xs text-slate-500">
              {authProvider === 'supabase'
                ? 'Accounts are secured with Supabase Auth and Row Level Security.'
                : 'Running with local server persistence. Connect SUPABASE_URL and SUPABASE_ANON_KEY on Render to switch to Supabase Auth and PostgreSQL.'}
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
