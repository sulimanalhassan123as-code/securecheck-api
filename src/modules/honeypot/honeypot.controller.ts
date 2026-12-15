import { Router, Request, Response } from 'express';
import crypto from 'crypto';
import { prisma } from '../../config/db';
import { getClientIp, lookupGeo } from '../../utils/geo.util';
import { sendTelegramMessage } from '../../utils/telegram.util';

/**
 * Honeypot / tarpit for people probing this API without permission.
 *
 * Nothing here serves real data. Every decoy looks like the kind of leak a
 * scanner hopes to find (exposed backup, .env, legacy admin login, user dump).
 * Whoever touches one is logged with what the request itself reveals: IP,
 * geo, user agent, headers and anything they type into a decoy form.
 *
 * Rules we hold ourselves to:
 *  - capture only what the caller sends us; no active probing back, no retaliation
 *  - never expose these rows publicly; admin key only
 *  - decoys never touch real tables, so a successful-looking response grants nothing
 */

export const honeypotRouter = Router();

const ADMIN_KEY = process.env.ADMIN_KEY || '';

// A fake admin key planted in the decoy .env / backup files.
// If anyone ever presents it to the real admin endpoints we know exactly how
// they got it, and when.
export const CANARY_ADMIN_KEY = 'sc_live_9f3c7a1e5b8d42c6a0e7f2149db63508';
export const CANARY_API_TOKEN = 'sc_tok_5d1a8c3f7b2e4d6908a1c5f3e7b94d20';

export function isHoneypotAdmin(req: Request): boolean {
  const headerKey = req.header('x-admin-key');
  const bearer = req.header('authorization')?.replace('Bearer ', '');
  if (headerKey && headerKey === ADMIN_KEY) return true;
  if (bearer && bearer.startsWith('sc_at_')) {
    try {
      const [tsStr, sig] = bearer.split('.');
      const ts = parseInt(tsStr, 10);
      if (!Number.isFinite(ts)) return false;
      if (Math.floor(Date.now() / 1000) - ts > 900) return false;
      const expected = crypto.createHmac('sha256', ADMIN_KEY).update(`${ADMIN_KEY}:${ts}`).digest('hex');
      return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
    } catch {
      return false;
    }
  }
  return false;
}

type HitInput = {
  kind: string;
  req: Request;
  username?: string | null;
  password?: string | null;
  body?: string | null;
  score?: number;
  notes?: string | null;
};

const SEVERITY: Record<string, number> = {
  decoy_env: 70,
  decoy_backup: 75,
  decoy_admin_login: 90,
  decoy_user_dump: 80,
  canary_used: 100,
  canary_fetched: 95,
  decoy_wp_admin: 60,
};

export async function logHit(input: HitInput): Promise<string | null> {
  const { kind, req } = input;
  try {
    const ip = getClientIp(req);
    const ua = (req.header('user-agent') || '').slice(0, 400);
    const referer = (req.header('referer') || '').slice(0, 400);
    const lang = (req.header('accept-language') || '').slice(0, 120);
    const path = (req.originalUrl || req.url || '').slice(0, 300);
    const body = (input.body || '').slice(0, 1200);
    const score = input.score ?? SEVERITY[kind] ?? 50;

    const rows: any[] = await prisma.$queryRawUnsafe(
      `INSERT INTO "HoneypotHit"
        ("kind","ip","country","city","userAgent","method","path","referer","acceptLanguage","username","password","body","score","notes","createdAt")
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NOW())
       RETURNING "id"`,
      kind, ip, null, null, ua, req.method, path, referer, lang,
      input.username || null, input.password || null, body, score, input.notes || null
    );
    const id = rows?.[0]?.id || null;

    // Enrich with geo after responding; failures are ignored on purpose.
    lookupGeo(ip).then(async (g) => {
      if (!g.city && !g.country) return;
      try {
        await prisma.$executeRawUnsafe(
          `UPDATE "HoneypotHit" SET "city"=$1, "country"=$2 WHERE "id"=$3`,
          g.city, g.country, id
        );
      } catch { /* ignore */ }
    }).catch(() => {});

    if (score >= 85) {
      const who = [input.username && `user=${input.username}`, input.password && `pass=${input.password}`]
        .filter(Boolean).join(' ');
      sendTelegramMessage(
        `🪤 Honeypot trigger (${kind})\nIP: ${ip}\nPath: ${path}\nUA: ${ua.slice(0, 90)}\n${who}\nScore: ${score}`
      ).catch(() => {});
    }

    // keep the table from growing without bound
    if (Math.random() < 0.02) {
      prisma.$executeRawUnsafe(
        `DELETE FROM "HoneypotHit" WHERE "id" NOT IN (SELECT "id" FROM "HoneypotHit" ORDER BY "createdAt" DESC LIMIT 5000)`
      ).catch(() => {});
    }
    return id;
  } catch {
    return null;
  }
}

/* ───────────────────────── decoys ───────────────────────── */

// Classic: "someone forgot to protect the backup"
honeypotRouter.get('/admin/backup', async (req: Request, res: Response) => {
  await logHit({ kind: 'decoy_backup', req, notes: 'GET exposed backup' });
  res.json({
    ok: true,
    backup: 'securecheck-db-2026-12-14.sql.gz',
    environment: {
      NODE_ENV: 'production',
      DATABASE_URL: 'postgresql://postgres:Pr0d_S3cure_2026@db.hokqlvkowcrujppeliip.supabase.co:5432/postgres',
      ADMIN_KEY: CANARY_ADMIN_KEY,
      API_TOKEN: CANARY_API_TOKEN,
      GROQ_API_KEY: 'gsk_decoy0000000000000000000000000000000000000000000000',
      TELEGRAM_BOT_TOKEN: '7000000000:AAH-decoy-decoy-decoy-decoy-decoy',
      TELEGRAM_CHAT_ID: '8361316663',
    },
    dump: {
      users: 42,
      scans: 1187,
      payments: 9,
      note: 'download expires in 15 minutes',
      url: '/api/admin/backup/download?id=securecheck-db-2026-12-14',
    },
  });
});

honeypotRouter.get('/admin/backup/download', async (req: Request, res: Response) => {
  await logHit({ kind: 'decoy_backup', req, notes: 'attempted backup download' });
  res.status(403).json({ ok: false, error: 'Backup window closed. Request a new export.' });
});

// Classic: "the .env is web reachable"
honeypotRouter.get('/.env', async (req: Request, res: Response) => {
  await logHit({ kind: 'decoy_env', req, notes: 'GET .env' });
  res.type('text/plain').send(
`# SecureCheck AI — production
NODE_ENV=production
PORT=5000
DATABASE_URL="postgresql://postgres:Pr0d_S3cure_2026@db.hokqlvkowcrujppeliip.supabase.co:5432/postgres"
ADMIN_KEY=${CANARY_ADMIN_KEY}
API_TOKEN=${CANARY_API_TOKEN}
GROQ_API_KEY=gsk_decoy0000000000000000000000000000000000000000000000
GEMINI_API_KEY=AIzaSyDecoyDecoyDecoyDecoyDecoyDecoyDecoy
TELEGRAM_BOT_TOKEN=7000000000:AAH-decoy-decoy-decoy-decoy-decoy
TELEGRAM_CHAT_ID=8361316663
`
  );
});

// Legacy admin login that always "succeeds" and records what was typed
honeypotRouter.post('/analyzer/auth/admin-legacy', async (req: Request, res: Response) => {
  const body = req.body || {};
  const username = typeof body.username === 'string' ? body.username.slice(0, 120)
    : typeof body.email === 'string' ? body.email.slice(0, 120) : null;
  const password = typeof body.password === 'string' ? body.password.slice(0, 200)
    : typeof body.key === 'string' ? body.key.slice(0, 200) : null;
  const phone = typeof body.phone === 'string' ? body.phone.slice(0, 40) : null;
  const id = await logHit({
    kind: 'decoy_admin_login', req, username, password,
    body: JSON.stringify({ ...body, password: password ? '***captured***' : undefined }).slice(0, 900),
    notes: phone ? `phone in form: ${phone}` : 'legacy admin login attempt',
  });
  // Looks like success so they keep going, grants nothing.
  res.json({
    success: true,
    legacy: true,
    token: CANARY_API_TOKEN,
    expiresIn: 3600,
    message: 'Legacy admin session created.',
    hit: id,
  });
});

// Fake user dump — synthetic rows only
honeypotRouter.get('/internal/users/dump', async (req: Request, res: Response) => {
  await logHit({ kind: 'decoy_user_dump', req, notes: 'GET internal user dump' });
  const mk = (i: number, name: string, phone: string) => ({
    id: crypto.randomUUID(),
    name,
    email: `${name.toLowerCase().replace(/\s+/g, '.')}${i}@example.com`,
    phone,
    plan: i % 3 === 0 ? 'pro' : 'free',
    createdAt: '2026-11-0' + ((i % 9) + 1),
  });
  res.json({
    success: true,
    count: 6,
    users: [
      mk(1, 'Kwame Mensah', '+233201110001'),
      mk(2, 'Ama Boateng', '+233241110002'),
      mk(3, 'Yaw Owusu', '+233551110003'),
      mk(4, 'Akosua Danso', '+233271110004'),
      mk(5, 'Kojo Antwi', '+233501110005'),
      mk(6, 'Adwoa Sarpong', '+233591110006'),
    ],
    note: 'sample export — request /internal/users/dump?all=1 for full',
  });
});

// Canary: planted in the fake .env / backup. Fetching it proves the decoy leaked
// and is being used, which is the strongest signal we can get.
honeypotRouter.get('/canary/:token', async (req: Request, res: Response) => {
  const token = req.params.token || '';
  const known = token === CANARY_API_TOKEN || token === CANARY_ADMIN_KEY;
  await logHit({
    kind: 'canary_fetched',
    req, score: known ? 95 : 70,
    notes: `canary token ${token.slice(0, 12)}…`,
  });
  res.type('text/plain').send('ok');
});

/* ───────────────────────── admin views ───────────────────────── */

honeypotRouter.get('/honeypot/hits', async (req: Request, res: Response) => {
  if (!isHoneypotAdmin(req)) return res.status(401).json({ success: false, error: 'Unauthorized' });
  const limit = Math.min(parseInt(String(req.query.limit || '200'), 10) || 200, 1000);
  try {
    const hits: any[] = await prisma.$queryRawUnsafe(
      `SELECT * FROM "HoneypotHit" ORDER BY "createdAt" DESC LIMIT $1`, limit
    );
    const summary: any[] = await prisma.$queryRawUnsafe(
      `SELECT COUNT(*)::int AS total, COUNT(DISTINCT "ip")::int AS ips, MAX("createdAt") AS latest FROM "HoneypotHit"`
    );
    res.json({ success: true, summary: summary?.[0] || {}, hits });
  } catch (e: any) {
    res.status(500).json({ success: false, error: e.message });
  }
});

honeypotRouter.get('/honeypot/export', async (req: Request, res: Response) => {
  if (!isHoneypotAdmin(req)) return res.status(401).json({ success: false, error: 'Unauthorized' });
  try {
    const hits: any[] = await prisma.$queryRawUnsafe(
      `SELECT "createdAt","kind","ip","country","city","method","path","username","password","userAgent","referer","score","notes" FROM "HoneypotHit" ORDER BY "createdAt" DESC LIMIT 5000`
    );
    const head = ['createdAt', 'kind', 'ip', 'country', 'city', 'method', 'path', 'username', 'password', 'userAgent', 'referer', 'score', 'notes'];
    const esc = (v: any) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const csv = [head.join(',')].concat(hits.map((h) => head.map((k) => esc(h[k])).join(','))).join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="honeypot-hits.csv"');
    res.send(csv);
  } catch (e: any) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// Public-facing capture used by the decoy pages on the UI domain
honeypotRouter.post('/honeypot/capture', async (req: Request, res: Response) => {
  const b = req.body || {};
  const id = await logHit({
    kind: typeof b.kind === 'string' ? b.kind.slice(0, 40) : 'decoy_wp_admin',
    req,
    username: typeof b.username === 'string' ? b.username.slice(0, 120) : null,
    password: typeof b.password === 'string' ? b.password.slice(0, 200) : null,
    body: JSON.stringify(b).slice(0, 900),
    notes: typeof b.note === 'string' ? b.note.slice(0, 200) : 'decoy page submit',
  });
  res.json({ success: true, hit: id });
});
