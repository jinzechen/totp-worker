// TOTP over Cloudflare Workers
//   GET /tok/<BASE32_SECRET>            -> 浏览器：显示 6 位码 + 倒计时页；程序（Accept: json）返回 JSON
//   GET /tok/<BASE32_SECRET>?format=json -> JSON {"code","remaining","period","digits"}
//   GET /api/totp/<BASE32_SECRET>        -> 永远 JSON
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

function htmlPage(code, remaining, digits) {
  const spaced = code.slice(0, Math.floor(digits / 2)) + " " + code.slice(Math.floor(digits / 2));
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>2FA 验证码</title>
<style>body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0;background:#0f172a;color:#f8fafc}
.code{font-size:56px;font-weight:700;letter-spacing:6px;padding:18px 28px;border-radius:14px;background:#1e293b}
.bar{width:240px;height:8px;background:#334155;border-radius:99px;margin-top:22px;overflow:hidden}
.bar>i{display:block;height:100%;background:#22c55e;width:${remaining / 30 * 100}%}
.t{margin-top:12px;color:#94a3b8}</style></head>
<body><div class="code">${spaced}</div><div class="bar"><i id="b"></i></div><div class="t">剩余 <b id="r">${remaining}</b> 秒</div>
<script>
let remain=${remaining}, total=${remaining};
setTimeout(()=>location.reload(), remain*1000+300);
setInterval(()=>{remain=Math.max(0,remain-1);document.getElementById('r').textContent=remain;document.getElementById('b').style.width=(remain/30*100)+'%';},1000);
</script></body></html>`;
}

function jsonResp(obj, status = 200) {
  return Response.json(obj, { status, headers: { "access-control-allow-origin": "*", "cache-control": "no-store" } });
}

async function handle(request, forceJson) {
  const url = new URL(request.url);
  const m = url.pathname.match(/^(?:\/api\/)?totp\/([A-Za-z2-7]+)\/?$/) || url.pathname.match(/^\/tok\/([A-Za-z2-7]+)\/?$/);
  if (!m) {
    return new Response(
      '<!doctype html><meta charset="utf-8"><title>TOTP</title><h3>TOTP</h3>' +
      '<p>GET <code>/tok/&lt;BASE32_SECRET&gt;</code>（浏览器打开看码，程序调用返 JSON）</p>' +
      '<p>可选参数：<code>?digits=6&amp;period=30</code></p>',
      { headers: { "content-type": "text/html; charset=utf-8" } }
    );
  }
  try {
    const digits = Math.min(10, Math.max(6, parseInt(url.searchParams.get("digits") || "6", 10) || 6));
    const period = Math.max(1, parseInt(url.searchParams.get("period") || "30", 10) || 30);
    const code = await totp(m[1], period, digits);
    const remaining = period - (Math.floor(Date.now() / 1000) % period);
    const wantsJson = forceJson || url.searchParams.get("format") === "json" ||
      (request.headers.get("accept") || "").includes("application/json") ||
      url.pathname.startsWith("/api/");
    if (wantsJson) return jsonResp({ code, remaining, period, digits });
    return new Response(htmlPage(code, remaining, digits), {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
  } catch (e) {
    return jsonResp({ error: String(e.message || e) }, 400);
  }
}

export default { fetch(request) { return handle(request, false); } };
