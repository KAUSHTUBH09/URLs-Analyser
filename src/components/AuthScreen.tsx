import { useMemo, useState, type FormEvent } from 'react';
import {
  Check,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { AuthSessionResponse } from '../../shared/types';
import { loginAccount, registerAccount } from '../lib/api';

interface AuthScreenProps {
  authProvider: 'supabase' | 'local';
  onAuthenticated: (session: AuthSessionResponse) => void;
}

const PORTAL_IMAGE_PATH = '/src/assets/images/auth_enterprise_glass_1798560717219.jpg';

function evaluatePassword(pw: string) {
  const checks = {
    length: pw.length >= 8,
    mixedCase: /[a-z]/.test(pw) && /[A-Z]/.test(pw),
    number: /\d/.test(pw),
    symbol: /[^A-Za-z0-9]/.test(pw),
  };
  const score = Object.values(checks).filter(Boolean).length;
  const label =
    pw.length === 0
      ? ''
      : score <= 1
        ? 'Weak'
        : score === 2
          ? 'Fair'
          : score === 3
            ? 'Good'
            : 'Strong';
  return { checks, score, label };
}

export function AuthScreen({ authProvider, onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [imageFailed, setImageFailed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  const pwStrength = useMemo(() => evaluatePassword(password), [password]);

  const switchMode = (nextMode: 'login' | 'register') => {
    setMode(nextMode);
    setError(null);
    setInfoMessage(null);
    setShowHelp(false);
    if (nextMode === 'login') {
      setConfirmPassword('');
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setInfoMessage(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError('Enter a valid email address.');
      return;
    }
    if (mode === 'register') {
      if (fullName.trim().length < 2) {
        setError('Enter your full name (at least 2 characters).');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match. Re-enter your confirmation password.');
        return;
      }
    } else if (!password) {
      setError('Enter your password to sign in.');
      return;
    }

    setSubmitting(true);
    try {
      const session =
        mode === 'register'
          ? await registerAccount({
              fullName: fullName.trim(),
              email: trimmedEmail,
              password,
            })
          : await loginAccount({ email: trimmedEmail, password });

      if (session.requiresEmailConfirmation || !session.token) {
        setInfoMessage(
          session.message ||
            'Account created. Check your email inbox to confirm your address before signing in.'
        );
        setMode('login');
        setPassword('');
        setConfirmPassword('');
        return;
      }

      onAuthenticated(session);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Authentication failed. Please try again.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  const strengthColor =
    pwStrength.score <= 1
      ? 'bg-red-600'
      : pwStrength.score === 2
        ? 'bg-amber-600'
        : pwStrength.score === 3
          ? 'bg-slate-700'
          : 'bg-emerald-600';

  const strengthTextColor =
    pwStrength.score <= 1
      ? 'text-red-700'
      : pwStrength.score === 2
        ? 'text-amber-700'
        : pwStrength.score === 3
          ? 'text-slate-700'
          : 'text-emerald-700';

  return (
    <div className="bg-auth-canvas min-h-screen w-full">
      <div className="mx-auto grid min-h-screen max-w-[1440px] grid-cols-1 items-stretch lg:grid-cols-12">
        {/* Left Enterprise Visual Showcase Panel */}
        <section className="relative hidden flex-col justify-between overflow-hidden lg:col-span-6 lg:m-5 lg:flex lg:rounded-2xl lg:border lg:border-slate-200/80">
          {/* Architectural background photo with resilient gradient fallback */}
          <div className="absolute inset-0 bg-gradient-to-br from-slate-800 via-slate-900 to-slate-950">
            {!imageFailed && (
              <img
                src={PORTAL_IMAGE_PATH}
                alt="Modern glass enterprise architecture representing precision security"
                referrerPolicy="no-referrer"
                onError={() => setImageFailed(true)}
                className="h-full w-full object-cover object-center"
              />
            )}
            <div
              className="absolute inset-0 bg-gradient-to-t from-slate-950/92 via-slate-900/58 to-slate-900/42"
              aria-hidden="true"
            />
          </div>

          {/* Top Brand Mark */}
          <div className="relative z-10 flex items-center justify-between px-10 pt-10">
            <div className="flex items-center gap-2.5 text-white">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-white/15 ring-1 ring-white/25 backdrop-blur-xs">
                <Shield className="h-4 w-4 text-white" aria-hidden="true" />
              </div>
              <span className="text-lg font-bold tracking-tight whitespace-nowrap">
                LinkGuard
              </span>
            </div>
            <span className="text-xs font-medium text-slate-200/90">
              URL Security Platform
            </span>
          </div>

          {/* Main editorial headline + illustrative inspection anatomy */}
          <div className="relative z-10 px-10 pb-10">
            <div className="max-w-lg">
              <h1 className="text-4xl leading-[1.12] font-semibold tracking-tight text-white [text-wrap:balance]">
                Trust every link before your team clicks.
              </h1>
              <p className="mt-4 text-sm leading-relaxed text-slate-200">
                LinkGuard performs static structural analysis across transport security,
                domain spoofing, redirect chains, and phishing patterns—without visiting
                or executing untrusted destinations.
              </p>
            </div>

            {/* Clean translucent example inspection card (explicitly labeled illustrative) */}
            <div className="mt-8 rounded-xl border border-white/15 bg-slate-950/65 p-5 backdrop-blur-md">
              <div className="flex items-center justify-between gap-4 border-b border-white/10 pb-3">
                <span className="text-xs text-slate-300">
                  Illustrative scan anatomy
                </span>
                <span className="font-mono text-xs font-medium text-red-300 tabular-nums">
                  Critical · 86 / 100
                </span>
              </div>
              <p className="mt-3 truncate font-mono text-xs text-white/95">
                http://paypa1-verify.account-check.zip/login
              </p>
              <dl className="mt-3.5 grid grid-cols-3 gap-4 border-t border-white/10 pt-3.5 text-xs">
                <div>
                  <dt className="text-slate-400">Transport</dt>
                  <dd className="mt-0.5 font-medium text-amber-300">Plain HTTP</dd>
                </div>
                <div>
                  <dt className="text-slate-400">Domain check</dt>
                  <dd className="mt-0.5 font-medium text-red-300">Lookalike</dd>
                </div>
                <div>
                  <dt className="text-slate-400">TLD profile</dt>
                  <dd className="mt-0.5 font-medium text-amber-300">.zip (high risk)</dd>
                </div>
              </dl>
            </div>

            <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-300/90">
              <span>12 structural checks</span>
              <span aria-hidden="true">·</span>
              <span>Private per-account history</span>
              <span aria-hidden="true">·</span>
              <span>Exportable audit reports</span>
            </div>
          </div>
        </section>

        {/* Right Authentication Portal */}
        <section className="flex flex-col justify-between px-6 py-8 sm:px-10 lg:col-span-6 lg:px-16 lg:py-12">
          {/* Mobile Brand Header */}
          <div className="flex items-center justify-between lg:justify-end">
            <div className="flex items-center gap-2 text-slate-900 lg:hidden">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-900 text-white">
                <Shield className="h-4 w-4" aria-hidden="true" />
              </div>
              <span className="text-base font-bold tracking-tight whitespace-nowrap">
                LinkGuard
              </span>
            </div>

            <span className="text-xs text-slate-500">
              {mode === 'login' ? 'New to LinkGuard?' : 'Already have an account?'}{' '}
              <button
                type="button"
                onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
                className="font-semibold text-slate-900 underline decoration-slate-300 underline-offset-4 transition-colors hover:decoration-slate-900"
              >
                {mode === 'login' ? 'Create account' : 'Sign in'}
              </button>
            </span>
          </div>

          {/* Centered Form Card */}
          <div className="mx-auto my-8 w-full max-w-[440px]">
            <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-sm shadow-slate-900/[0.03] sm:p-9">
              <div className="flex items-center gap-2.5 text-slate-900">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 bg-slate-50">
                  <Lock className="h-4 w-4 text-slate-800" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-lg font-semibold tracking-tight text-slate-900">
                    {mode === 'login' ? 'Sign in to workspace' : 'Create your account'}
                  </h2>
                  <p className="text-xs text-slate-500">
                    {mode === 'login'
                      ? 'Access your URL analyzer and saved scan records.'
                      : 'Set up your private URL security workspace.'}
                  </p>
                </div>
              </div>

              {/* Segmented mode switch */}
              <div className="mt-6 flex items-center gap-1 rounded-lg bg-slate-100 p-1">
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
                  Sign up
                </button>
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
                      className="block text-xs font-semibold text-slate-700"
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
                      className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 transition-colors focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                    />
                  </div>
                )}

                <div>
                  <label
                    htmlFor="auth-email"
                    className="block text-xs font-semibold text-slate-700"
                  >
                    Work email
                  </label>
                  <input
                    id="auth-email"
                    type="email"
                    autoComplete="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="name@company.com"
                    className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 transition-colors focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="auth-password"
                      className="block text-xs font-semibold text-slate-700"
                    >
                      Password
                    </label>
                    {mode === 'login' && (
                      <button
                        type="button"
                        onClick={() => setShowHelp((prev) => !prev)}
                        className="text-xs font-medium text-slate-500 transition-colors hover:text-slate-900"
                      >
                        Trouble signing in?
                      </button>
                    )}
                  </div>
                  <div className="relative mt-1.5">
                    <input
                      id="auth-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete={
                        mode === 'login' ? 'current-password' : 'new-password'
                      }
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={
                        mode === 'register'
                          ? 'Minimum 8 characters'
                          : 'Enter your password'
                      }
                      className="block w-full rounded-lg border border-slate-300 bg-white py-2.5 pr-10 pl-3.5 text-sm text-slate-900 placeholder:text-slate-400 transition-colors focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 transition-colors hover:text-slate-900 focus-visible:outline-none"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>

                  {/* Password Strength Meter during registration */}
                  {mode === 'register' && password.length > 0 && (
                    <div className="mt-2.5 space-y-2">
                      <div className="flex items-center gap-1.5">
                        {[1, 2, 3, 4].map((segment) => (
                          <div
                            key={segment}
                            className={`h-1 flex-1 rounded-full transition-colors ${
                              segment <= pwStrength.score
                                ? strengthColor
                                : 'bg-slate-200'
                            }`}
                          />
                        ))}
                        <span
                          className={`ml-1.5 text-xs font-medium tabular-nums ${strengthTextColor}`}
                        >
                          {pwStrength.label}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-slate-500">
                        <span
                          className={`flex items-center gap-1 ${
                            pwStrength.checks.length ? 'text-emerald-700' : ''
                          }`}
                        >
                          <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                          8+ characters
                        </span>
                        <span
                          className={`flex items-center gap-1 ${
                            pwStrength.checks.mixedCase ? 'text-emerald-700' : ''
                          }`}
                        >
                          <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                          Upper &amp; lowercase
                        </span>
                        <span
                          className={`flex items-center gap-1 ${
                            pwStrength.checks.number ? 'text-emerald-700' : ''
                          }`}
                        >
                          <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                          Includes a number
                        </span>
                        <span
                          className={`flex items-center gap-1 ${
                            pwStrength.checks.symbol ? 'text-emerald-700' : ''
                          }`}
                        >
                          <Check className="h-3 w-3 shrink-0" aria-hidden="true" />
                          Special character
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                {mode === 'register' && (
                  <div>
                    <label
                      htmlFor="auth-confirm-password"
                      className="block text-xs font-semibold text-slate-700"
                    >
                      Confirm password
                    </label>
                    <input
                      id="auth-confirm-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      className={`mt-1.5 block w-full rounded-lg border bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 transition-colors focus:outline-none focus:ring-2 ${
                        confirmPassword && confirmPassword !== password
                          ? 'border-red-300 focus:border-red-600 focus:ring-red-600/10'
                          : 'border-slate-300 focus:border-slate-900 focus:ring-slate-900/10'
                      }`}
                    />
                    {confirmPassword && confirmPassword !== password && (
                      <p className="mt-1 text-xs text-red-700">
                        Passwords do not match.
                      </p>
                    )}
                  </div>
                )}

                {mode === 'login' && showHelp && (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs leading-relaxed text-slate-600">
                    {authProvider === 'supabase'
                      ? 'Confirm your email address if you recently signed up, or reset your password from your Supabase project Authentication panel.'
                      : 'Verify your email and password match the account you registered in this workspace. Create a new account anytime if needed.'}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="mt-2 flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2 disabled:opacity-60"
                >
                  {submitting && (
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                  )}
                  <span>
                    {mode === 'login'
                      ? 'Sign in to LinkGuard'
                      : 'Create secure account'}
                  </span>
                </button>
              </form>

              <div className="mt-6 flex items-start gap-2.5 border-t border-slate-100 pt-4 text-xs leading-relaxed text-slate-500">
                <ShieldCheck
                  className="mt-0.5 h-4 w-4 shrink-0 text-slate-400"
                  aria-hidden="true"
                />
                <span>
                  {authProvider === 'supabase'
                    ? 'Protected by Supabase Auth with strict Row Level Security on every saved scan record.'
                    : 'Protected with salted password hashing and server-verified sessions. Set SUPABASE_URL and SUPABASE_ANON_KEY on Render for Supabase Auth.'}
                </span>
              </div>
            </div>
          </div>

          {/* Quiet Footer */}
          <footer className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span>© {new Date().getFullYear()} LinkGuard</span>
            <span>Static URL inspection · No outbound requests</span>
          </footer>
        </section>
      </div>
    </div>
  );
}
