# totp-worker

一个跑在 Cloudflare Workers 上的开源 TOTP（2FA 验证码）计算器。

## 用法

部署后访问：

```
https://<你的worker>.<你的子域>.workers.dev/tok/<BASE32_SECRET>
```

返回：

```json
{"code":"572809","remaining":20,"period":30,"digits":6}
```

可选参数：`?digits=6&period=30`（默认 6 位、30 秒）。

## 一键部署

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jinzechen/totp-worker)

点按钮 → 登录/授权 Cloudflare → 直接部署，得到 `https://totp.<你的子域>.workers.dev`。

## 手动部署

Cloudflare 控制台 → Workers & Pages → Create → Worker → 把 `worker.js` 粘贴进去 → Deploy。

或：

```bash
npm i -g wrangler
wrangler login
wrangler deploy
```

## 注意

URL 里包含 TOTP secret，拿到链接的人就能生成该账号的 2FA 码，请勿公开传播。


## 示例部署

- https://2fa.jinzechen.fun/tok/<BASE32_SECRET>
