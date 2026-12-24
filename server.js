const express = require('express');
const app = express();
const PORT = process.env.PORT || 3000;

// 简单的地址校验：仅允许公网 http/https 网址
function isSafeUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (!['http:', 'https:'].includes(u.protocol)) return false;
    const host = u.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '0.0.0.0' ||
      host.startsWith('127.') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

// 首页：居中输入框，提交后在新标签页打开代理结果
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>简易网页代理</title>
  <style>
    body {
      margin: 0;
      font-family: system-ui, sans-serif;
      display: flex;
      justify-content: center;
      align-items: center;
      height: 100vh;
      background: #111827;
      color: #f9fafb;
    }
    .card {
      width: 100%;
      max-width: 520px;
      padding: 28px;
      border-radius: 12px;
      background: #1f2937;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.3);
      text-align: center;
    }
    h1 { margin: 0 0 18px; font-size: 20px; font-weight: 600; }
    form { display: flex; gap: 8px; }
    input {
      flex: 1;
      padding: 10px 14px;
      border-radius: 8px;
      border: 1px solid #374151;
      background: #111827;
      color: #fff;
      font-size: 14px;
    }
    button {
      padding: 10px 18px;
      border-radius: 8px;
      border: none;
      background: #2563eb;
      color: #fff;
      cursor: pointer;
      font-size: 14px;
    }
    button:hover { background: #1d4ed8; }
  </style>
</head>
<body>
  <div class="card">
    <h1>简易网页代理</h1>
    <form id="proxyForm">
      <input id="urlInput" type="text" placeholder="输入网址，例如 https://example.com" required />
      <button type="submit">在新标签页打开</button>
    </form>
  </div>
  <script>
    const form = document.getElementById('proxyForm');
    const input = document.getElementById('urlInput');
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      let url = input.value.trim();
      if (!/^https?:\\/\\//i.test(url)) url = 'https://' + url;
      window.open('/fetch?url=' + encodeURIComponent(url), '_blank', 'noopener,noreferrer');
    });
  </script>
</body>
</html>`);
});

// 动态代理接口
app.get('/fetch', async (req, res) => {
  const targetUrl = req.query.url;
  if (!targetUrl || !isSafeUrl(targetUrl)) {
    return res.status(400).send('无效或不允许访问的网址');
  }

  try {
    const response = await fetch(targetUrl, {
      headers: {
        'User-Agent': req.headers['user-agent'] || 'Mozilla/5.0',
      },
      redirect: 'follow',
    });

    const contentType = response.headers.get('content-type') || 'text/html; charset=utf-8';
    res.setHeader('Content-Type', contentType);

    if (contentType.includes('text/html')) {
      let html = await response.text();
      const baseTag = `<base href="${response.url}">`;
      if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (match) => `${match}${baseTag}`);
      } else {
        html = baseTag + html;
      }
      return res.send(html);
    }

    const buffer = Buffer.from(await response.arrayBuffer());
    return res.send(buffer);
  } catch (err) {
    console.error('代理请求失败:', err.message);
    return res.status(502).send('连接目标网站失败：' + err.message);
  }
});

app.listen(PORT, () => {
  console.log(`代理服务已启动，端口：${PORT}`);
});
