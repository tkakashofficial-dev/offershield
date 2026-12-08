# OfferShield: is this job offer real?

Multimodal AI that detects job-offer scams from a screenshot. Built at **Builders & Brews: Dubai** (Nebius hackathon, DMCC AI Centre, December 2026).

Drop a screenshot of an offer letter, WhatsApp message or job ad, and OfferShield:

1. **Sees**: a vision-language model (Nemotron-3.5-Super-VL on Nebius Token Factory) reads the image like a fraud analyst. It flags typos, missing letterheads, free email domains and phone numbers that don't match the claimed country.
2. **Understands**: GLM-5.4 on Nebius Token Factory extracts the company, role, salary, contacts and any fees requested.
3. **Verifies**: Tavily searches the live web for the company's registration, scam reports and salary benchmarks.
4. **Decides**: it returns a risk score, a company check (Verified / Not found / Impersonated), a salary check, red flags, questions to ask, and a ready-to-send verification reply, with cited sources.

## Tech stack

- **Nebius Token Factory**: `nvidia/Nemotron-3.5-Super-VL` (vision) and `zai-org/GLM-5.4` (reasoning), with automatic retry and fallback models
- **Tavily Search API**: live web evidence
- **Node.js** (no dependencies) and vanilla HTML/CSS/JS
- Per-IP rate limiting and a daily cap for public demos

## Run locally

```bash
cp .env.example .env   # add your keys
npm start              # http://localhost:3001
```

## Deploy

Works on any Node 18+ host (Render, Railway, a Nebius Cloud VM). Set the variables from `.env.example` as environment variables. The server listens on `PORT`.

> In the UAE, employers pay visa and recruitment costs. Never pay to get a job.
