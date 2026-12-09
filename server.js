// OfferShield - AI job-offer scam detector with vision.
// Nebius Token Factory: Nemotron VL (reads screenshots/PDF photos) + GLM-5.4 (reasoning). Tavily: live web verification.
// Zero dependencies, Node 18+. Keys come from environment variables (or a local .env that is never committed).
const http = require("http");
const fs = require("fs");
const path = require("path");

for (const p of [path.join(__dirname, ".env")]) {
  if (!fs.existsSync(p)) continue;
  for (const line of fs.readFileSync(p, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z_]+)\s*=\s*(.*)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
}
const KEY = process.env.NEBIUS_API_KEY;
const TAVILY = process.env.TAVILY_API_KEY;
const BASE = (process.env.NEBIUS_BASE_URL || "https://api.tokenfactory.us-north1.nebius.com/v1").replace(/\/$/, "");
const TEXT_MODEL = process.env.NEBIUS_MODEL || "zai-org/GLM-5.4";
const VISION_MODEL = process.env.VISION_MODEL || "nvidia/Nemotron-3.5-Super-VL";
const PORT = process.env.PORT || 3001;

// Simple protection for a public deployment: each visitor (IP) gets a limited number of checks per hour,
// plus a global daily cap, so nobody can burn through the API credits.
const PER_IP_PER_HOUR = +process.env.RATE_LIMIT_PER_HOUR || 8;
const DAILY_CAP = +process.env.DAILY_CAP || 300;
const hits = new Map(); // ip -> [timestamps]
let day = new Date().toDateString(), dayCount = 0;
function allow(ip) {
  const now = Date.now(), today = new Date().toDateString();
  if (today !== day) { day = today; dayCount = 0; hits.clear(); }
  if (dayCount >= DAILY_CAP) return "Daily demo limit reached. Please try again tomorrow.";
  const list = (hits.get(ip) || []).filter((t) => now - t < 3600e3);
  if (list.length >= PER_IP_PER_HOUR) return "You've reached the demo limit for this hour. Please try again later.";
  list.push(now); hits.set(ip, list); dayCount++;
  return null;
}
const clientIp = (req) => (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress;

// Retry on overload (429/5xx) and fall back to backup models so demos never break.
const FALLBACKS = {
  [TEXT_MODEL]: [TEXT_MODEL, "zai-org/GLM-5.3", "deepseek-ai/DeepSeek-V4.1-Flash-1017", "zai-org/GLM-5.3-Flash"],
  [VISION_MODEL]: [VISION_MODEL, VISION_MODEL, VISION_MODEL],
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function chat(model, messages) {
  const models = FALLBACKS[model] || [model];
  let lastErr;
  for (let i = 0; i < models.length; i++) {
    const m = models[i];
    try {
      const r = await fetch(`${BASE}/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${KEY}` },
        body: JSON.stringify({ model: m, temperature: 0.2, messages }),
        signal: AbortSignal.timeout(40000),
      });
      if (r.ok) {
        if (i > 0) console.log(`  -> answered by fallback ${m}`);
        return (await r.json()).choices[0].message.content;
      }
      lastErr = new Error(`Nebius ${r.status}: ${(await r.text()).slice(0, 200)}`);
      if (r.status !== 429 && r.status < 500) throw lastErr; // real error, don't retry
    } catch (e) { lastErr = e; if (/Nebius 4(0|1|2)\d/.test(e.message) && !/429/.test(e.message)) throw e; }
    console.log(`  -> ${m} busy (${lastErr.message.slice(0, 60)}), retrying...`);
    await sleep(1500 * (i + 1));
  }
  throw new Error("Nebius servers are busy right now - please press Analyze again in a few seconds.");
}
const json = (t) => { const m = t.match(/\{[\s\S]*\}/); return JSON.parse(m ? m[0] : t); };

async function search(query) {
  const r = await fetch("https://api.tavily.com/search", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${TAVILY}` },
    body: JSON.stringify({ query, search_depth: "basic", max_results: 4 }),
  });
  if (!r.ok) throw new Error(`Tavily ${r.status}`);
  return ((await r.json()).results || []).map((x) => ({ title: x.title, url: x.url, content: (x.content || "").slice(0, 600), query }));
}

// emit(event) streams each agent step to the browser as it happens (no-op for the plain JSON endpoint).
async function analyze({ text, image }, emit = () => {}) {
  const timings = {};
  let t0 = Date.now();

  // 1. VISION - read the screenshot like a forensic analyst
  let vision = null;
  if (image) emit({ type: "step", step: "vision", status: "start", model: VISION_MODEL });
  else emit({ type: "step", step: "vision", status: "skip" });
  if (image) try {
    vision = json(await chat(VISION_MODEL, [{
      role: "user",
      content: [
        { type: "text", text: `You are a document-forensics analyst checking a job offer or interview invitation image (screenshot, letter, WhatsApp chat, email, LinkedIn message or ad). Reply ONLY with JSON:
{"document_type": string, "transcription": "full text you can read", "visual_findings": [{"finding": string, "severity": "high"|"medium"|"low"}], "looks_professional": boolean}
visual_findings should cover: logo quality, spelling/grammar errors, free email domains (gmail/yahoo/outlook), phone country codes vs claimed location, missing letterhead/signature/stamp, formatting, urgency language, payment requests.` },
        { type: "image_url", image_url: { url: image } },
      ],
    }]));
    timings.vision = Date.now() - t0;
    emit({ type: "step", step: "vision", status: "done", ms: timings.vision, data: { document_type: vision.document_type, visual_findings: vision.visual_findings || [] } });
  } catch (e) {
    if (!text) throw new Error("The vision model is busy right now. Please press Analyze again in a few seconds, or paste the message text.");
    console.log("  -> vision failed, continuing with text only:", e.message);
    emit({ type: "step", step: "vision", status: "error", message: "Vision model busy, continuing with the text only" });
  }
  const offerText = [text, vision?.transcription].filter(Boolean).join("\n\n---\n\n");
  if (!offerText.trim()) throw new Error("Paste the offer or interview message, or drop a screenshot.");

  // 2. EXTRACT + PLAN
  t0 = Date.now();
  emit({ type: "step", step: "extract", status: "start", model: TEXT_MODEL });
  const facts = json(await chat(TEXT_MODEL, [
    { role: "system", content: "You analyze job offers and interview invitations for the UAE/GCC job market. Interview scams often ask for fees, use free email or chat apps, or skip real interviews. Reply ONLY with JSON." },
    { role: "user", content: `Offer:\n"""${offerText.slice(0, 5000)}"""\n\nReturn JSON: {"company": string|null, "role": string|null, "location": string|null, "salary_offered": string|null, "contact_email": string|null, "contact_phone": string|null, "fees_requested": string|null, "queries": [3 web searches: 1) is "<company>" a real registered company in UAE (official site/LinkedIn), 2) "<company> job offer scam" or "<email domain> recruitment scam", 3) average salary for <role> in <location> 2026]}` },
  ]));
  timings.extract = Date.now() - t0;
  const { queries: plannedQueries = [], ...extracted } = facts;
  emit({ type: "step", step: "extract", status: "done", ms: timings.extract, data: extracted });

  // 3. SEARCH - each query is a tool call; results stream back as they arrive
  t0 = Date.now();
  const queries = plannedQueries.slice(0, 3);
  emit({ type: "step", step: "search", status: "start", data: { queries } });
  const perQuery = await Promise.all(queries.map(async (q, i) => {
    emit({ type: "tool", id: i, query: q, status: "start" });
    const found = await search(q).catch(() => []);
    emit({ type: "tool", id: i, query: q, status: "done", results: found.map(({ title, url }) => ({ title, url })) });
    return found;
  }));
  const results = perQuery.flat();
  timings.search = Date.now() - t0;
  emit({ type: "step", step: "search", status: "done", ms: timings.search, data: { count: results.length } });
  const evidence = results.map((r, i) => `[${i + 1}] ${r.title} (${r.url})\n${r.content}`).join("\n\n");

  // 4. VERDICT
  t0 = Date.now();
  emit({ type: "step", step: "verdict", status: "start", model: TEXT_MODEL });
  const verdict = json(await chat(TEXT_MODEL, [
    { role: "system", content: "You are OfferShield, protecting job seekers in the UAE from recruitment fraud. UAE law: employers pay visa and recruitment costs; candidates must never pay. Cite evidence like [2]. Reply ONLY with JSON." },
    { role: "user", content: `Offer text:\n"""${offerText.slice(0, 5000)}"""\n\nVisual forensics: ${JSON.stringify(vision?.visual_findings || "no image")}\nExtracted: ${JSON.stringify(facts)}\n\nWeb evidence:\n${evidence}\n\nReturn JSON: {"verdict": "Legit" | "Needs checking" | "Suspicious" | "Scam", "risk_score": 0-100, "summary": 2 sentences, "company_check": {"status": "Verified"|"Unclear"|"Not found"|"Impersonated", "detail": string}, "salary_check": {"offered": string, "market": string, "status": "Realistic"|"High"|"Unrealistic"|"Low"|"Unknown"}, "red_flags": [strings], "green_flags": [strings], "questions_to_ask": [3 strings], "next_steps": [3 strings], "safe_reply": "a short polite message the candidate can send back to verify the offer or interview"}` },
  ]));
  timings.verdict = Date.now() - t0;
  emit({ type: "step", step: "verdict", status: "done", ms: timings.verdict });

  return { vision, facts, verdict, sources: results.map(({ title, url }) => ({ title, url })), timings, models: { vision: image ? VISION_MODEL : null, text: TEXT_MODEL } };
}

// Follow-up questions about a finished check. The browser sends back the verdict context it received.
async function ask({ question, context = {}, history = [] }) {
  const q = String(question || "").trim().slice(0, 500);
  if (!q) throw new Error("Type a question first.");
  const ctx = JSON.stringify({
    verdict: context.verdict, facts: context.facts,
    sources: (context.sources || []).slice(0, 12).map((s, i) => `[${i + 1}] ${s.title} ${s.url}`),
  }).slice(0, 8000);
  const past = (Array.isArray(history) ? history : []).slice(-6)
    .filter((m) => m && (m.role === "user" || m.role === "assistant"))
    .map((m) => ({ role: m.role, content: String(m.content || "").slice(0, 1500) }));
  return chat(TEXT_MODEL, [
    { role: "system", content: "You are OfferShield, an AI agent that protects job seekers in the UAE from recruitment fraud. You already analysed the candidate's job offer or interview invitation; the analysis is below. Answer follow-up questions briefly (under 120 words), practically and kindly. Cite sources like [2] when you rely on them. UAE law: employers pay visa and recruitment costs. Never tell the user to pay anything. Plain text only, no markdown headings.\n\nAnalysis:\n" + ctx },
    ...past,
    { role: "user", content: q },
  ]);
}
const askHits = new Map();
function allowAsk(ip) {
  const now = Date.now(), list = (askHits.get(ip) || []).filter((t) => now - t < 3600e3);
  if (list.length >= 20) return "You've reached the follow-up limit for this hour.";
  list.push(now); askHits.set(ip, list); return null;
}
function readBody(req, max) {
  return new Promise((resolve, reject) => {
    let body = "", size = 0;
    req.on("data", (c) => { size += c.length; if (size < max) body += c; });
    req.on("end", () => size >= max ? reject(new Error("Image too large (max ~8 MB).")) : resolve(JSON.parse(body || "{}")));
    req.on("error", reject);
  });
}

http.createServer((req, res) => {
  if (req.method === "GET" && (req.url === "/" || req.url === "/index.html")) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(fs.readFileSync(path.join(__dirname, "index.html")));
  }
  const STATIC = {
    "/sample-offer.png": ["sample-offer.png", "image/png"],
    "/og.png": ["og.png", "image/png"],
    "/favicon.svg": ["favicon.svg", "image/svg+xml"],
    "/favicon.ico": ["favicon.svg", "image/svg+xml"],
  };
  if (req.method === "GET" && STATIC[req.url]) {
    const [file, type] = STATIC[req.url];
    res.writeHead(200, { "Content-Type": type, "Cache-Control": "public, max-age=86400" });
    return res.end(fs.readFileSync(path.join(__dirname, file)));
  }
  if (req.method === "GET" && req.url === "/health") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    return res.end("ok");
  }
  // Streaming agent run: one JSON event per line (NDJSON) so the UI shows each step live.
  if (req.method === "POST" && req.url === "/api/check/stream") {
    const limited = allow(clientIp(req));
    if (limited) {
      res.writeHead(429, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: limited }));
    }
    readBody(req, 12e6).then(async (input) => {
      res.writeHead(200, { "Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no" });
      const emit = (e) => { if (!res.writableEnded) res.write(JSON.stringify(e) + "\n"); };
      const ping = setInterval(() => emit({ type: "ping" }), 10000); // keep proxies from closing a quiet stream
      try { emit({ type: "result", data: await analyze(input, emit) }); }
      catch (e) { console.error(e); emit({ type: "error", message: e.message }); }
      finally { clearInterval(ping); res.end(); }
    }).catch((e) => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: e.message }));
    });
    return;
  }
  if (req.method === "POST" && req.url === "/api/ask") {
    const limited = allowAsk(clientIp(req));
    if (limited) {
      res.writeHead(429, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: limited }));
    }
    readBody(req, 2e5).then(ask).then((answer) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ answer }));
    }).catch((e) => {
      console.error(e);
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: e.message }));
    });
    return;
  }
  if (req.method === "POST" && req.url === "/api/check") {
    const limited = allow(clientIp(req));
    if (limited) {
      res.writeHead(429, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ error: limited }));
    }
    let body = "", size = 0;
    req.on("data", (c) => { size += c.length; if (size < 12e6) body += c; });
    req.on("end", async () => {
      try {
        if (size >= 12e6) throw new Error("Image too large (max ~8 MB).");
        const out = await analyze(JSON.parse(body || "{}"));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(out));
      } catch (e) {
        console.error(e);
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: e.message }));
      }
    });
    return;
  }
  res.writeHead(404); res.end("Not found");
}).listen(PORT, () => console.log(`OfferShield running -> http://localhost:${PORT}`));
