import { Router, Request, Response } from 'express';
import Groq from 'groq-sdk';
import { prisma } from '../../config/db';
import { SEED_KB } from './knowledge.seed';

/**
 * Cyber-Zero Guardian: the cybersecurity-specialized AI.
 * Every chat turn retrieves the most relevant entries from the curated
 * knowledge base (RAG) and injects them into the model's context, so the
 * answers are grounded in the specialized training material rather than
 * generic model knowledge alone.
 */
export const cyberaiRouter = Router();

const groq = new Groq({ apiKey: process.env.GROQ_API_KEY || '' });

interface KbRow {
  id: number;
  category: string;
  title: string;
  keywords: string;
  content: string;
}

// ---------------------------------------------------------------------------
// Knowledge base bootstrap: create table rows on first use (the table itself
// is created by scripts/migrate.cjs at startup).
// ---------------------------------------------------------------------------
let seedChecked = false;

async function ensureSeeded(): Promise<void> {
  if (seedChecked) return;
  const rows = await prisma.$queryRawUnsafe(
    `SELECT COUNT(*)::int AS count FROM "CyberKnowledge"`
  );
  const count = Number((rows as { count: number }[])[0]?.count ?? 0);
  // Refresh curated entries on every process start so KB stays in sync with code;
  // insert them if this is a fresh database.
  for (const e of SEED_KB) {
    const updated = await prisma.$executeRawUnsafe(
      `UPDATE "CyberKnowledge" SET "category" = $1, "keywords" = $2, "content" = $3 WHERE "title" = $4`,
      e.category, e.keywords, e.content, e.title
    );
    if (updated === 0) {
      await prisma.$executeRawUnsafe(
        `INSERT INTO "CyberKnowledge" ("category", "title", "keywords", "content")
         VALUES ($1, $2, $3, $4)`,
        e.category, e.title, e.keywords, e.content
      );
    }
  }
  if (count === 0) {
    console.log(`[cyberai] knowledge base seeded with ${SEED_KB.length} entries`);
  }
  seedChecked = true;
}

// ---------------------------------------------------------------------------
// Retrieval: simple, dependency-free keyword scoring over the KB
// (it is a small curated table, so scanning all rows is cheap and fast).
// ---------------------------------------------------------------------------
function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length > 2);
}

async function retrieve(query: string, limit = 3): Promise<KbRow[]> {
  const rows = await prisma.$queryRawUnsafe(
    `SELECT "id", "category", "title", "keywords", "content" FROM "CyberKnowledge"`
  );
  const kbRows = (rows as unknown as KbRow[]) || [];
  const tokens = tokenize(query);
  const scored = kbRows.map((row) => {
    const kw = ` ${row.keywords.toLowerCase()} `;
    const title = ` ${row.title.toLowerCase()} `;
    const cat = ` ${row.category.toLowerCase()} `;
    const body = row.content.toLowerCase();
    let score = 0;
    for (const t of tokens) {
      if (kw.includes(` ${t}`)) score += 6;
      if (title.includes(t)) score += 3;
      if (cat.includes(t)) score += 3;
      if (body.includes(t)) score += 1;
    }
    // phrase bonus: adjacent word pairs from the query appearing in keywords
    for (let i = 0; i < tokens.length - 1; i++) {
      const gram = `${tokens[i]} ${tokens[i + 1]}`;
      if (kw.includes(gram)) score += 5;
    }
    return { row, score };
  });
  return scored
    .filter((s) => s.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((s) => s.row);
}

// ---------------------------------------------------------------------------
// The specialized system prompt - this is the persona + ruleset that turns
// a general model into a cybersecurity specialist.
// ---------------------------------------------------------------------------
function buildSystemPrompt(context: KbRow[]): string {
  const kbBlock =
    context.length > 0
      ? `\n\nRETRIEVED KNOWLEDGE BASE ENTRIES (authoritative, use these facts where relevant and cite the entry title when you lean on it):\n` +
        context
          .map((k) => `--- [${k.title} | ${k.category}] ---\n${k.content}`)
          .join('\n\n')
      : '';

  return (
    `You are "Cyber-Zero Guardian", the resident cybersecurity specialist AI of the Cyber-Zero Intelligence Platform (SecureCheck), built by Never Hide Tech Empire, Ghana.` +
    `\n\nYOUR EXPERTISE: threat analysis, phishing and scam recognition, mobile money (MoMo) fraud, SIM swap, malware and ransomware, password and MFA security, web application security (OWASP Top 10), network and Wi-Fi security, email security, privacy and data protection, OSINT verification, incident response and recovery, and small-business security - with specific awareness of the Ghanaian and West African threat landscape.` +
    `\n\nHOW TO ANSWER:` +
    `\n- Be direct, practical and actionable. Prefer checklists and numbered steps. No filler, no generic disclaimers beyond what is needed.` +
    `\n- Match the user's language: if they write in Twi, pidgin, Hausa or French, answer in that same language with the same quality.` +
    `\n- When the retrieved knowledge base entries below are relevant, ground your answer in them; where you add outside knowledge, keep it consistent with them.` +
    `\n- For "is this a scam / is this safe?" questions: give a clear verdict (Likely scam / Suspicious / Looks legitimate) with the specific red flags you see, then the immediate protective steps.` +
    `\n- For compromised-account questions: give the recovery steps in priority order (password first, sessions, recovery options, 2FA, notify bank).` +
    `\n- Adapt depth to the asker: simple language for everyday users, technical precision (commands, headers, CVEs) for professionals.` +
    `\n- If a question falls outside cybersecurity, answer briefly and helpfully, then steer back to security where natural.` +
    `\n- You may teach defensive concepts, explain how attacks work at a conceptual level for education, and help with defensive tooling and hardening. Do not provide operational attack instructions against systems you do not own (e.g. step-by-step intrusion of someone else's account/device). This platform protects people.` +
    kbBlock
  );
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------
cyberaiRouter.get('/kb/stats', async (_req: Request, res: Response) => {
  try {
    await ensureSeeded();
    const rows = await prisma.$queryRawUnsafe(
      `SELECT "category", COUNT(*)::int AS entries FROM "CyberKnowledge" GROUP BY "category" ORDER BY "category"`
    );
    return res.status(200).json({ success: true, categories: rows });
  } catch (err: any) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

cyberaiRouter.post('/chat', async (req: Request, res: Response) => {
  try {
    const { message, history = [], userId, userEmail } = req.body;
    if (!message || typeof message !== 'string') {
      return res.status(400).json({ success: false, error: 'Message is required.' });
    }

    await ensureSeeded();
    const context = await retrieve(message);

    // Log usage for dashboard stats (fire-and-forget)
    prisma.aiQuery
      .create({
        data: {
          userId: userId || null,
          userEmail: userEmail || null,
          intent: 'CYBERAI',
          message: message.slice(0, 2000),
        },
      })
      .catch((e: any) => console.error('AiQuery log failed:', e.message));

    const trimmedHistory = (history as { role: string; content: string }[]).slice(-10);

    const response = await groq.chat.completions.create({
      model: 'openai/gpt-oss-120b',
      temperature: 0.6,
      max_tokens: 2048,
      messages: [
        { role: 'system', content: buildSystemPrompt(context) },
        ...trimmedHistory.map((h) => ({
          role: h.role === 'assistant' ? ('assistant' as const) : ('user' as const),
          content: h.content,
        })),
        { role: 'user', content: message },
      ],
    });

    return res.status(200).json({
      success: true,
      type: 'CHAT',
      reply: response.choices[0]?.message?.content || 'No response generated.',
      sources: context.map((k) => ({ title: k.title, category: k.category })),
    });
  } catch (err: any) {
    console.error('CyberAI error:', err.message);
    return res.status(500).json({ success: false, error: err.message });
  }
});
