// TOTP over Cloudflare Workers
// GET /tok/<BASE32_SECRET>  -> {"code":"123456","remaining":25,"period":30,"digits":6}
// 可选 ?digits=6&period=30
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function b32decode(s) {
  s = s.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, val = 0;
  const out = [];
  for (const ch of s) {
    val = (val << 5) | ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

async function totp(secret, period = 30, digits = 6) {
  const keyData = b32decode(secret);
  if (!keyData.length) throw new Error("invalid secret");
  const counter = Math.floor(Date.now() / 1000 / period);
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(counter / 4294967296));
  dv.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey("raw", keyData, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf));
  const o = sig[19] & 0x0f;
  const code = (((sig[o] & 0x7f) << 24) | (sig[o + 1] << 16) | (sig[o + 2] << 8) | sig[o + 3]) % 10 ** digits;
  return String(code).padStart(digits, "0");
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/tok\/([A-Za-z2-7]+)\/?$/);
    if (!m) {
      return new Response(
        '<!doctype html><meta charset="utf-8"><title>TOTP</title>' +
        '<h3>TOTP</h3><p>GET <code>/tok/&lt;BASE32_SECRET&gt;</code></p>' +
        '<p>可选参数：<code>?digits=6&amp;period=30</code></p>',
        { headers: { "content-type": "text/html; charset=utf-8" } }
      );
    }
    try {
      const digits = Math.min(10, Math.max(6, parseInt(url.searchParams.get("digits") || "6", 10) || 6));
      const period = Math.max(1, parseInt(url.searchParams.get("period") || "30", 10) || 30);
      const code = await totp(m[1], period, digits);
      const remaining = period - (Math.floor(Date.now() / 1000) % period);
      return Response.json(
        { code, remaining, period, digits },
        { headers: { "access-control-allow-origin": "*", "cache-control": "no-store" } }
      );
    } catch (e) {
      return Response.json({ error: String(e.message || e) }, { status: 400, headers: { "access-control-allow-origin": "*" } });
    }
  },
};
