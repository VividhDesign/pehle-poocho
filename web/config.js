// Where the AI endpoints live. GitHub Pages serves the main branch and talks to the Groq server,
// which leaves screenshots to the reader on the phone. Anywhere else the page asks its own
// server (GET /healthz) whether it can read images with a vision model.
// The Nebius static site overwrites this file at build time (see README, "Deploy").
const pages = location.hostname.endsWith('github.io');
export const API_BASE = pages ? 'https://pehle-poocho.onrender.com' : '';
export const AI_READER = !pages;
