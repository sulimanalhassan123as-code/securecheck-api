import { Request } from 'express';

/**
 * Verifies a Supabase access token so the API can trust who is asking.
 *
 * Before this existed, /analyzer/history and /analyzer/dashboard-stats scoped
 * results by a userEmail / userId taken straight from the query string. Anyone
 * who knew or guessed an address could read that person's scans. Identity now
 * comes from a token the client cannot forge; query parameters are ignored for
 * non-admin callers.
 */

const SUPABASE_URL = process.env.SUPABASE_URL || 'https://hokqlvkowcrujppeliip.supabase.co';
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imhva3Fsdmtvd2NydWpwcGVsaWlwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3Nzk3MTg1MDUsImV4cCI6MjA5NTI5NDUwNX0._iO6p71kJRiBWH-fJ1j7GWDNmMcjSMN5nseNU4VN8tE';

export type VerifiedUser = { id: string; email: string | null } | null;

const cache = new Map<string, { user: VerifiedUser; expires: number }>();
const TTL_OK = 5 * 60 * 1000;
const TTL_FAIL = 30 * 1000;

export async function verifySupabaseUser(req: Request): Promise<VerifiedUser> {
  const header = req.header('authorization') || '';
  const token = header.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : '';
  // Admin tokens are two-part HMAC strings; Supabase JWTs have three parts.
  if (!token || token.split('.').length !== 3) return null;

  const now = Date.now();
  const hit = cache.get(token);
  if (hit && hit.expires > now) return hit.user;

  try {
    const res = await fetch(SUPABASE_URL + '/auth/v1/user', {
      headers: { apikey: SUPABASE_ANON_KEY, Authorization: 'Bearer ' + token },
    });
    if (!res.ok) { cache.set(token, { user: null, expires: now + TTL_FAIL }); return null; }
    const body: any = await res.json();
    if (!body || !body.id) { cache.set(token, { user: null, expires: now + TTL_FAIL }); return null; }
    const user: VerifiedUser = { id: body.id, email: body.email || null };
    cache.set(token, { user, expires: now + TTL_OK });
    return user;
  } catch {
    cache.set(token, { user: null, expires: now + TTL_FAIL });
    return null;
  }
}
