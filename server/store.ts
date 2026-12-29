import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type {
  AuthSessionResponse,
  HistoryStats,
  RiskLevel,
  UrlAnalysisRecord,
  UrlAnalysisResult,
  UserProfile,
} from '../shared/types.ts';

function stripWrappingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function getSupabaseConfig() {
  const rawUrl =
    process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '';
  const rawKey =
    process.env.SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_ANON_KEY ||
    process.env.SUPABASE_PUBLISHABLE_KEY ||
    process.env.VITE_SUPABASE_PUBLISHABLE_KEY ||
    '';

  const url = stripWrappingQuotes(rawUrl).replace(/\/+$/, '');
  const anonKey = stripWrappingQuotes(rawKey);
  if (!url || !anonKey) {
    return null;
  }
  return { url, anonKey };
}

function mapSupabaseAuthError(
  error: { message?: string; status?: number },
  action: 'register' | 'login'
): AppError {
  const rawMsg = (error.message || '').trim();
  const lower = rawMsg.toLowerCase();

  if (lower.includes('email not confirmed')) {
    return new AppError(
      'Your email is not confirmed yet. Check your inbox for the confirmation link, or turn off "Confirm email" in Supabase → Authentication → Providers → Email.',
      403
    );
  }
  if (lower.includes('email signups are disabled') || lower.includes('signups not allowed')) {
    return new AppError(
      'Email signups are disabled in Supabase. Go to Authentication → Providers → Email, turn "Enable Email provider" ON (keep "Confirm email" OFF), and click Save.',
      403
    );
  }
  if (
    lower.includes('already registered') ||
    lower.includes('already exists') ||
    lower.includes('user already')
  ) {
    return new AppError(
      'An account with this email already exists. Switch to Sign in instead.',
      409
    );
  }
  if (lower.includes('rate limit') || error.status === 429) {
    return new AppError(
      'Supabase rate limit reached. Wait a minute and try again, or turn off "Confirm email" in Supabase → Authentication → Providers → Email.',
      429
    );
  }
  if (
    lower.includes('invalid api key') ||
    lower.includes('apikey') ||
    lower.includes('fetch failed') ||
    lower.includes('enotfound') ||
    lower.includes('invalid url')
  ) {
    return new AppError(
      'Could not connect to Supabase. Verify SUPABASE_URL (https://xxx.supabase.co) and SUPABASE_ANON_KEY in your Render Environment Variables.',
      502
    );
  }
  if (lower.includes('database error saving new user')) {
    return new AppError(
      'Supabase could not save the user profile. Re-run supabase/schema.sql in Supabase SQL Editor and try again.',
      500
    );
  }
  if (lower.includes('invalid login credentials')) {
    return new AppError(
      'Incorrect email or password. Double-check your password (or confirm your email / sign up again).',
      401
    );
  }
  if (rawMsg) {
    return new AppError(rawMsg, error.status && error.status >= 400 ? error.status : 400);
  }
  return new AppError(
    action === 'register'
      ? 'Registration failed. Please check your details and try again.'
      : 'Sign in failed. Please check your email and password.',
    action === 'register' ? 400 : 401
  );
}

export function isSupabaseConfigured(): boolean {
  return Boolean(getSupabaseConfig());
}

export function getAuthProviderMode(): 'supabase' | 'local' {
  return isSupabaseConfigured() ? 'supabase' : 'local';
}

function createSupabaseClient(accessToken?: string): SupabaseClient {
  const cfg = getSupabaseConfig();
  if (!cfg) {
    throw new Error('Supabase environment variables are not configured.');
  }
  return createClient(cfg.url, cfg.anonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
    global: accessToken
      ? {
          headers: {
            Authorization: `Bearer ${accessToken}`,
          },
        }
      : undefined,
  });
}

// ---------------------------------------------------------------------------
// Local Preview Persistence Adapter (used only when Supabase env vars unset)
// ---------------------------------------------------------------------------

interface LocalUserRow {
  id: string;
  email: string;
  fullName: string;
  passwordSalt: string;
  passwordHash: string;
  createdAt: string;
}

interface LocalStoreData {
  users: LocalUserRow[];
  analyses: UrlAnalysisRecord[];
}

const SESSION_SECRET = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
const revokedTokens = new Set<string>();
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'local-store.json');

function ensureSafeStorePath(): string {
  if (!STORE_PATH.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid local store path.');
  }
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  return STORE_PATH;
}

function readLocalStore(): LocalStoreData {
  const filePath = ensureSafeStorePath();
  if (!fs.existsSync(filePath)) {
    return { users: [], analyses: [] };
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<LocalStoreData>;
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      analyses: Array.isArray(parsed.analyses) ? parsed.analyses : [],
    };
  } catch (error) {
    console.error('Failed to read local store:', error);
    return { users: [], analyses: [] };
  }
}

function writeLocalStore(data: LocalStoreData): void {
  const filePath = ensureSafeStorePath();
  const tempPath = `${filePath}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempPath, filePath);
}

function hashPassword(password: string, salt?: string): Promise<{ salt: string; hash: string }> {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, actualSalt, 64, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve({ salt: actualSalt, hash: derivedKey.toString('hex') });
    });
  });
}

async function verifyPassword(password: string, salt: string, expectedHash: string): Promise<boolean> {
  const { hash } = await hashPassword(password, salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expectedHash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function signLocalToken(userId: string): string {
  const payload = Buffer.from(
    JSON.stringify({ sub: userId, exp: Date.now() + TOKEN_TTL_MS, jti: crypto.randomUUID() })
  ).toString('base64url');
  const signature = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${signature}`;
}

function verifyLocalToken(token: string): string | null {
  if (!token || revokedTokens.has(token)) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, signature] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      sub?: string;
      exp?: number;
    };
    if (!decoded.sub || typeof decoded.exp !== 'number' || decoded.exp < Date.now()) {
      return null;
    }
    return decoded.sub;
  } catch {
    return null;
  }
}

function toPublicUser(row: LocalUserRow): UserProfile {
  return {
    id: row.id,
    email: row.email,
    fullName: row.fullName,
    createdAt: row.createdAt,
  };
}

function mapSupabaseAnalysisRow(row: Record<string, unknown>): UrlAnalysisRecord {
  return {
    id: String(row.id ?? ''),
    userId: String(row.user_id ?? ''),
    url: String(row.url ?? ''),
    hostname: String(row.hostname ?? ''),
    protocol: String(row.protocol ?? ''),
    riskScore: Number(row.risk_score ?? 0),
    riskLevel: (row.risk_level as RiskLevel) || 'Low',
    summary: String(row.summary ?? ''),
    findings: Array.isArray(row.findings) ? (row.findings as UrlAnalysisRecord['findings']) : [],
    recommendations: Array.isArray(row.recommendations)
      ? (row.recommendations as string[])
      : [],
    checksPassed: Number(row.checks_passed ?? 0),
    checksTotal: Number(row.checks_total ?? 0),
    createdAt: String(row.created_at ?? new Date().toISOString()),
  };
}

async function ensureSupabaseUserProfile(
  client: SupabaseClient,
  id: string,
  email: string,
  fullName: string
): Promise<UserProfile> {
  const { data: existing, error: selectErr } = await client
    .from('users')
    .select('id, email, full_name, created_at')
    .eq('id', id)
    .maybeSingle();

  if (!selectErr && existing) {
    return {
      id: String(existing.id),
      email: String(existing.email),
      fullName: String(existing.full_name || fullName || ''),
      createdAt: String(existing.created_at),
    };
  }

  const { data: inserted, error: insertErr } = await client
    .from('users')
    .upsert(
      {
        id,
        email,
        full_name: fullName,
      },
      { onConflict: 'id' }
    )
    .select('id, email, full_name, created_at')
    .single();

  if (insertErr || !inserted) {
    // Gracefully return Auth profile if users table hasn't been migrated yet
    console.error('Supabase user profile sync warning:', insertErr);
    return {
      id,
      email,
      fullName,
      createdAt: new Date().toISOString(),
    };
  }

  return {
    id: String(inserted.id),
    email: String(inserted.email),
    fullName: String(inserted.full_name || fullName || ''),
    createdAt: String(inserted.created_at),
  };
}

export class AppError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

// ---------------------------------------------------------------------------
// Public Store API (Supabase when configured, local scrypt store otherwise)
// ---------------------------------------------------------------------------

export async function registerUser(input: {
  fullName: string;
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  const email = input.email.trim().toLowerCase();
  const fullName = input.fullName.trim();

  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient();
    const { data, error } = await supabase.auth.signUp({
      email,
      password: input.password,
      options: {
        data: {
          full_name: fullName,
        },
      },
    });

    if (error) {
      console.error('Supabase signUp error:', error.message);
      throw mapSupabaseAuthError(error, 'register');
    }
    if (!data.user) {
      throw new AppError('Registration did not return a user account.', 400);
    }

    // Supabase returns an empty identities array when email already exists and confirmation is enabled.
    if (Array.isArray(data.user.identities) && data.user.identities.length === 0) {
      throw new AppError(
        'An account with this email already exists. Switch to Sign in (and check your email to confirm it if needed).',
        409
      );
    }

    if (!data.session) {
      return {
        token: '',
        user: {
          id: data.user.id,
          email: data.user.email ?? email,
          fullName,
          createdAt: data.user.created_at ?? new Date().toISOString(),
        },
        requiresEmailConfirmation: true,
        message:
          'Account created! Check your email inbox to confirm your address before signing in—or turn off "Confirm email" in Supabase → Authentication → Providers → Email for instant login.',
      };
    }

    const authedClient = createSupabaseClient(data.session.access_token);
    const profile = await ensureSupabaseUserProfile(
      authedClient,
      data.user.id,
      data.user.email ?? email,
      fullName
    );
    return {
      token: data.session.access_token,
      user: profile,
    };
  }

  // Local scrypt persistence fallback
  const store = readLocalStore();
  if (store.users.some((u) => u.email === email)) {
    throw new AppError('An account with this email already exists. Please sign in instead.', 409);
  }
  const { salt, hash } = await hashPassword(input.password);
  const newUser: LocalUserRow = {
    id: crypto.randomUUID(),
    email,
    fullName,
    passwordSalt: salt,
    passwordHash: hash,
    createdAt: new Date().toISOString(),
  };
  store.users.push(newUser);
  writeLocalStore(store);

  return {
    token: signLocalToken(newUser.id),
    user: toPublicUser(newUser),
  };
}

export async function loginUser(input: {
  email: string;
  password: string;
}): Promise<AuthSessionResponse> {
  const email = input.email.trim().toLowerCase();

  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient();
    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password: input.password,
    });

    if (error) {
      console.error('Supabase signIn error:', error.message);
      throw mapSupabaseAuthError(error, 'login');
    }
    if (!data.session || !data.user) {
      throw new AppError('Sign in did not return a valid session. Please try again.', 401);
    }

    const authedClient = createSupabaseClient(data.session.access_token);
    const metaName =
      typeof data.user.user_metadata?.full_name === 'string'
        ? data.user.user_metadata.full_name
        : '';
    const profile = await ensureSupabaseUserProfile(
      authedClient,
      data.user.id,
      data.user.email ?? email,
      metaName
    );
    return {
      token: data.session.access_token,
      user: profile,
    };
  }

  const store = readLocalStore();
  const user = store.users.find((u) => u.email === email);
  if (!user) {
    throw new AppError('Invalid email or password.', 401);
  }
  const valid = await verifyPassword(input.password, user.passwordSalt, user.passwordHash);
  if (!valid) {
    throw new AppError('Invalid email or password.', 401);
  }
  return {
    token: signLocalToken(user.id),
    user: toPublicUser(user),
  };
}

export async function authenticateToken(token: string): Promise<UserProfile | null> {
  if (!token) return null;

  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) {
      return null;
    }
    const metaName =
      typeof data.user.user_metadata?.full_name === 'string'
        ? data.user.user_metadata.full_name
        : '';
    return ensureSupabaseUserProfile(
      supabase,
      data.user.id,
      data.user.email ?? '',
      metaName
    );
  }

  const userId = verifyLocalToken(token);
  if (!userId) return null;
  const store = readLocalStore();
  const user = store.users.find((u) => u.id === userId);
  return user ? toPublicUser(user) : null;
}

export async function logoutToken(token: string): Promise<void> {
  if (!token) return;
  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    await supabase.auth.signOut().catch((err) => {
      console.error('Supabase signOut warning:', err);
    });
    return;
  }
  revokedTokens.add(token);
}

export async function saveAnalysis(
  token: string,
  user: UserProfile,
  result: UrlAnalysisResult
): Promise<UrlAnalysisRecord> {
  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    const { data, error } = await supabase
      .from('url_analyses')
      .insert({
        user_id: user.id,
        url: result.url,
        hostname: result.hostname,
        protocol: result.protocol,
        risk_score: result.riskScore,
        risk_level: result.riskLevel,
        summary: result.summary,
        findings: result.findings,
        recommendations: result.recommendations,
        checks_passed: result.checksPassed,
        checks_total: result.checksTotal,
      })
      .select('*')
      .single();

    if (error || !data) {
      console.error('Supabase insert url_analyses failed:', error);
      throw new AppError(
        'Could not save the analysis. Ensure the url_analyses table and RLS policies from supabase/schema.sql are applied.',
        500
      );
    }
    return mapSupabaseAnalysisRow(data as Record<string, unknown>);
  }

  const store = readLocalStore();
  const record: UrlAnalysisRecord = {
    id: crypto.randomUUID(),
    userId: user.id,
    url: result.url,
    hostname: result.hostname,
    protocol: result.protocol,
    riskScore: result.riskScore,
    riskLevel: result.riskLevel,
    summary: result.summary,
    findings: result.findings,
    recommendations: result.recommendations,
    checksPassed: result.checksPassed,
    checksTotal: result.checksTotal,
    createdAt: new Date().toISOString(),
  };
  store.analyses.unshift(record);
  writeLocalStore(store);
  return record;
}

export async function listUserAnalyses(
  token: string,
  user: UserProfile,
  filters: { search?: string; riskLevel?: RiskLevel | 'All' }
): Promise<{ records: UrlAnalysisRecord[]; stats: HistoryStats }> {
  let allRecords: UrlAnalysisRecord[] = [];

  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    const { data, error } = await supabase
      .from('url_analyses')
      .select('*')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false })
      .limit(200);

    if (error) {
      console.error('Supabase query url_analyses failed:', error);
      throw new AppError(
        'Could not load scan history. Check your Supabase table setup and RLS policies.',
        500
      );
    }
    allRecords = (data ?? []).map((row) => mapSupabaseAnalysisRow(row as Record<string, unknown>));
  } else {
    const store = readLocalStore();
    allRecords = store.analyses
      .filter((item) => item.userId === user.id)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  }

  const totalScans = allRecords.length;
  const flaggedScans = allRecords.filter(
    (r) => r.riskLevel === 'High' || r.riskLevel === 'Critical'
  ).length;
  const cleanScans = allRecords.filter((r) => r.riskLevel === 'Low').length;
  const averageRiskScore =
    totalScans > 0
      ? Math.round(allRecords.reduce((sum, r) => sum + r.riskScore, 0) / totalScans)
      : 0;

  let filtered = allRecords;
  if (filters.riskLevel && filters.riskLevel !== 'All') {
    filtered = filtered.filter((r) => r.riskLevel === filters.riskLevel);
  }
  if (filters.search && filters.search.trim()) {
    const needle = filters.search.trim().toLowerCase();
    filtered = filtered.filter(
      (r) =>
        r.url.toLowerCase().includes(needle) ||
        r.hostname.toLowerCase().includes(needle) ||
        r.summary.toLowerCase().includes(needle)
    );
  }

  return {
    records: filtered,
    stats: {
      totalScans,
      flaggedScans,
      cleanScans,
      averageRiskScore,
    },
  };
}

export async function getUserAnalysisById(
  token: string,
  user: UserProfile,
  id: string
): Promise<UrlAnalysisRecord | null> {
  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    const { data, error } = await supabase
      .from('url_analyses')
      .select('*')
      .eq('id', id)
      .eq('user_id', user.id)
      .maybeSingle();

    if (error) {
      console.error('Supabase fetch analysis failed:', error);
      throw new AppError('Could not load the selected scan record.', 500);
    }
    return data ? mapSupabaseAnalysisRow(data as Record<string, unknown>) : null;
  }

  const store = readLocalStore();
  return store.analyses.find((item) => item.id === id && item.userId === user.id) ?? null;
}

export async function deleteUserAnalysisById(
  token: string,
  user: UserProfile,
  id: string
): Promise<boolean> {
  if (isSupabaseConfigured()) {
    const supabase = createSupabaseClient(token);
    const { data, error } = await supabase
      .from('url_analyses')
      .delete()
      .eq('id', id)
      .eq('user_id', user.id)
      .select('id');

    if (error) {
      console.error('Supabase delete analysis failed:', error);
      throw new AppError('Could not delete the scan record.', 500);
    }
    return Array.isArray(data) && data.length > 0;
  }

  const store = readLocalStore();
  const idx = store.analyses.findIndex((item) => item.id === id && item.userId === user.id);
  if (idx === -1) return false;
  store.analyses.splice(idx, 1);
  writeLocalStore(store);
  return true;
}
