import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { z } from 'zod';
import type { RiskLevel, UserProfile } from './shared/types.ts';
import { analyzeUrl, validateAndNormalizeUrlInput } from './server/analyzer.ts';
import {
  AppError,
  authenticateToken,
  deleteUserAnalysisById,
  getAuthProviderMode,
  getUserAnalysisById,
  listUserAnalyses,
  loginUser,
  logoutToken,
  registerUser,
  saveAnalysis,
} from './server/store.ts';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';

// Trust reverse proxy (Render / Cloud Run) for accurate rate-limit IP keys
app.set('trust proxy', 1);

app.use(express.json({ limit: '64kb' }));

// Baseline security headers (omit X-Frame-Options so iframe previews work cleanly)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

// Lightweight in-memory sliding window rate limiter
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const ip = req.ip || 'unknown';
    const key = `${req.path}:${ip}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      if (rateBuckets.size > 5000) {
        for (const [k, v] of rateBuckets.entries()) {
          if (v.resetAt <= now) rateBuckets.delete(k);
        }
      }
      next();
      return;
    }
    if (bucket.count >= maxRequests) {
      res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
      return;
    }
    bucket.count += 1;
    next();
  };
}

const authLimiter = createRateLimiter(25, 60_000);
const analyzeLimiter = createRateLimiter(45, 60_000);

interface AuthedRequest extends Request {
  user?: UserProfile;
  token?: string;
}

function extractBearerToken(req: Request): string {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return '';
  return header.slice('Bearer '.length).trim();
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): Promise<void> {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  try {
    const user = await authenticateToken(token);
    if (!user) {
      res.status(401).json({ error: 'Your session has expired or is invalid. Please sign in again.' });
      return;
    }
    req.user = user;
    req.token = token;
    next();
  } catch (error) {
    console.error('Auth verification error:', error);
    res.status(500).json({ error: 'Could not verify your session.' });
  }
}

const registerSchema = z.object({
  fullName: z.string().trim().min(2, 'Enter your full name (at least 2 characters).').max(80),
  email: z.string().trim().email('Enter a valid email address.').max(160),
  password: z.string().min(8, 'Password must be at least 8 characters.').max(128),
});

const loginSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.').max(160),
  password: z.string().min(1, 'Enter your password.').max(128),
});

const analyzeSchema = z.object({
  url: z.string().trim().min(1, 'Enter a URL to analyze.').max(2048),
});

const uuidSchema = z.string().uuid('Invalid scan record identifier.');

const riskLevelParamSchema = z.enum(['All', 'Low', 'Medium', 'High', 'Critical']);

// Public non-secret config route
app.get('/api/config', (_req, res) => {
  res.json({ authProvider: getAuthProviderMode() });
});

// Lightweight uptime check endpoint (supports HEAD and GET for UptimeRobot / Cron monitors)
app.head('/api/health', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).end();
});

app.get('/api/health', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    ok: true,
    service: 'linkguard',
    uptime: Math.round(process.uptime()),
  });
});

// Phase 4: Authentication routes
app.post('/api/auth/register', authLimiter, async (req, res, next) => {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration details.' });
      return;
    }
    const session = await registerUser(parsed.data);
    res.status(201).json(session);
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/login', authLimiter, async (req, res, next) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid login details.' });
      return;
    }
    const session = await loginUser(parsed.data);
    res.json(session);
  } catch (error) {
    next(error);
  }
});

app.post('/api/auth/logout', async (req, res, next) => {
  try {
    const token = extractBearerToken(req);
    if (token) {
      await logoutToken(token);
    }
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

// Phase 2 & 3: Protected URL Analysis & History API routes
app.post('/api/analyze', analyzeLimiter, requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const parsedBody = analyzeSchema.safeParse(req.body);
    if (!parsedBody.success) {
      res.status(400).json({ error: parsedBody.error.issues[0]?.message ?? 'Invalid URL input.' });
      return;
    }
    const validation = validateAndNormalizeUrlInput(parsedBody.data.url);
    if (!validation.valid) {
      res.status(400).json({ error: validation.error ?? 'Invalid URL format.' });
      return;
    }
    const analysis = analyzeUrl(parsedBody.data.url);
    const saved = await saveAnalysis(req.token!, req.user!, analysis);
    res.status(201).json({ analysis: saved, parsed: analysis.parsed });
  } catch (error) {
    next(error);
  }
});

app.get('/api/history', requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const rawSearch = typeof req.query.search === 'string' ? req.query.search.slice(0, 200) : '';
    const rawLevel = typeof req.query.riskLevel === 'string' ? req.query.riskLevel : 'All';
    const levelParsed = riskLevelParamSchema.safeParse(rawLevel);
    const riskLevel: RiskLevel | 'All' = levelParsed.success ? levelParsed.data : 'All';
    const result = await listUserAnalyses(req.token!, req.user!, {
      search: rawSearch,
      riskLevel,
    });
    res.json(result);
  } catch (error) {
    next(error);
  }
});

app.get('/api/history/:id', requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const idParsed = uuidSchema.safeParse(req.params.id);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid scan identifier.' });
      return;
    }
    const record = await getUserAnalysisById(req.token!, req.user!, idParsed.data);
    if (!record) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.json({ analysis: record });
  } catch (error) {
    next(error);
  }
});

app.delete('/api/history/:id', requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const idParsed = uuidSchema.safeParse(req.params.id);
    if (!idParsed.success) {
      res.status(400).json({ error: 'Invalid scan identifier.' });
      return;
    }
    const deleted = await deleteUserAnalysisById(req.token!, req.user!, idParsed.data);
    if (!deleted) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    res.json({ ok: true });
  } catch (error) {
    next(error);
  }
});

// Unknown API route handler
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// Global error handler (never leaks internals or stack traces)
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof AppError) {
    res.status(err.status).json({ error: err.message });
    return;
  }
  console.error('Unhandled server error:', err);
  res.status(500).json({ error: 'Something went wrong on the server. Please try again.' });
});

async function startServer() {
  const httpServer = http.createServer(app);

  if (!isProduction) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: { server: httpServer },
        watch: null,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtml = path.resolve(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`LinkGuard server listening on http://0.0.0.0:${PORT} (${getAuthProviderMode()} mode)`);

    // Gentle self-ping only when explicitly running on Render / KEEP_ALIVE_URL in production
    const keepAliveBase = (
      process.env.KEEP_ALIVE_URL ||
      (isProduction ? process.env.RENDER_EXTERNAL_URL : '') ||
      ''
    )
      .trim()
      .replace(/\/+$/, '');

    if (keepAliveBase && /^https?:\/\//i.test(keepAliveBase)) {
      const intervalMs = 12 * 60 * 1000; // every 12 minutes
      const timer = setInterval(() => {
        fetch(`${keepAliveBase}/api/health`, { method: 'GET' }).catch(() => {
          // Non-fatal keep-alive miss
        });
      }, intervalMs);
      timer.unref();
    }
  });

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}. Closing server gracefully...`);
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
