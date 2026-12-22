// Render's free plan puts a service to sleep after 15 minutes without requests, and waking it can
// take longer than Twilio waits for a webhook (15 s), so the first call after a quiet spell fails.
// Between KEEP_AWAKE_FROM and KEEP_AWAKE_UNTIL (for example the judging days) the server requests
// its own public /healthz every 10 minutes, which counts as traffic and keeps it awake. Outside that
// window it does nothing, so the free plan's monthly hours are not used up.
// Dates are ISO, in UTC: "2027-02-04" or "2027-02-04T17:00Z". A plain date for UNTIL means the end
// of that day.
const DAY = 24 * 60 * 60 * 1000;
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

function parse(s, endOfDay) {
  const v = String(s ?? '').trim();
  if (!v) return NaN;
  const t = Date.parse(v);
  return DATE_ONLY.test(v) && endOfDay ? t + DAY : t;
}

/** @returns {{from:number, until:number}|null} null when UNTIL is missing or unreadable */
export function keepAwakeWindow(from, until) {
  const a = parse(from, false);
  const b = parse(until, true);
  if (Number.isNaN(b)) return null;
  return { from: Number.isNaN(a) ? -Infinity : a, until: b };
}

/**
 * @param {object} o
 * @param {string} o.url  the public health URL, e.g. https://host/healthz
 * @param {string} [o.from]
 * @param {string} o.until
 * @returns {{window:{from:number,until:number}, tick:()=>boolean, stop:()=>void}|null}
 */
export function startKeepAwake({
  url,
  from,
  until,
  everyMs = 10 * 60 * 1000,
  now = Date.now,
  ping = (u) => fetch(u, { signal: AbortSignal.timeout(30_000) }),
}) {
  const w = keepAwakeWindow(from, until);
  if (!url || !w) return null;
  const tick = () => {
    const t = now();
    if (t < w.from || t >= w.until) return false;
    Promise.resolve()
      .then(() => ping(url))
      .catch(() => {});
    return true;
  };
  const timer = setInterval(tick, everyMs);
  timer.unref?.();
  return { window: w, tick, stop: () => clearInterval(timer) };
}
