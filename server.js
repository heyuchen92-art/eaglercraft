const express = require('express');
const { Readable } = require('stream');

const app = express();
const PORT = process.env.PORT || 3000;

// 解析表单和常见请求体，方便代理 POST 请求
app.use(express.raw({ type: '*/*', limit: '10mb' }));

// 基础安全校验：仅允许公网 http/https 地址
function isSafeUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (!['http:', 'https:'].includes(u.protocol)) return false;
    const host = u.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '0.0.0.0' ||
      host === '[::1]' ||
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

// 把任意相对/绝对 URL 转为走 /fetch 的代理 URL
function toProxyUrl(raw, baseUrl) {
  if (!raw) return raw;
  const trimmed = raw.trim();
  if (
    trimmed === '' ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('/fetch?url=') ||
    /^(data:|blob:|javascript:|mailto:|tel:|about:)/i.test(trimmed)
  ) {
    return trimmed;
  }
  try {
    const abs = new URL(trimmed, baseUrl).href;
    if (!/^https?:\/\//i.test(abs)) return trimmed;
    return '/fetch?url=' + encodeURIComponent(abs);
  } catch {
    return trimmed;
  }
}

// 重写 srcset 属性
function rewriteSrcset(srcset, baseUrl) {
  return srcset
    .split(',')
    .map((part) => {
      const trimmed = part.trim();
      if (!trimmed) return '';
      const spaceIdx = trimmed.search(/\s/);
      if (spaceIdx === -1) return toProxyUrl(trimmed, baseUrl);
      const url = trimmed.slice(0, spaceIdx);
      const descriptor = trimmed.slice(spaceIdx);
      return toProxyUrl(url, baseUrl) + descriptor;
    })
    .join(', ');
}

// 重写 CSS 中的 url(...) 和 @import "..."
function rewriteCss(css, baseUrl) {
  css = css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (match, quote, url) => {
    const proxied = toProxyUrl(url, baseUrl);
    return `url(${quote}${proxied}${quote})`;
  });
  css = css.replace(/@import\s+(['"])([^'"]+)\1/gi, (match, quote, url) => {
    const proxied = toProxyUrl(url, baseUrl);
    return `@import ${quote}${proxied}${quote}`;
  });
  return css;
}

// 生成注入到目标网页 <head> 的前端拦截脚本
function getInjectedScript(baseUrl) {
  const safeBase = JSON.stringify(baseUrl);
  return (
    '<script data-proxy-injected="true">' +
    '(function(){' +
    'var BASE=' + safeBase + ';' +
    'function px(u){' +
    'if(!u||typeof u!=="string")return u;' +
    'var t=u.trim();' +
    'if(!t||t[0]==="#"||t.indexOf("/fetch?url=")===0||/^(data:|blob:|javascript:|mailto:|tel:|about:)/i.test(t))return u;' +
    'try{' +
    'var full=new URL(t,BASE).href;' +
    'if(!/^https?:\\/\\//i.test(full))return u;' +
    'return "/fetch?url="+encodeURIComponent(full);' +
    '}catch(e){return u;}' +
    '}' +
    // 拦截 fetch
    'var origFetch=window.fetch;' +
    'if(origFetch){' +
    'window.fetch=function(input,init){' +
    'try{' +
    'if(typeof input==="string"){input=px(input);}' +
    'else if(input instanceof URL){input=px(input.href);}' +
    'else if(input&&typeof input.url==="string"){input=new Request(px(input.url),input);}' +
    '}catch(e){}' +
    'return origFetch.call(this,input,init);' +
    '};' +
    '}' +
    // 拦截 XMLHttpRequest
    'var origOpen=XMLHttpRequest.prototype.open;' +
    'XMLHttpRequest.prototype.open=function(method,url){' +
    'var args=Array.prototype.slice.call(arguments);' +
    'if(typeof url==="string"){args[1]=px(url);}' +
    'return origOpen.apply(this,args);' +
    '};' +
    // 拦截 window.open
    'var origWinOpen=window.open;' +
    'window.open=function(url,target,features){' +
    'if(typeof url==="string"){url=px(url);}' +
    'return origWinOpen.call(this,url,target,features);' +
    '};' +
    // 拦截点击 <a> 标签，防止动态链接跳出代理
    'document.addEventListener("click",function(e){' +
    'var a=e.target&&e.target.closest?e.target.closest("a[href]"):null;' +
    'if(!a)return;' +
    'var raw=a.getAttribute("href");' +
    'if(!raw||raw[0]==="#"||raw.indexOf("/fetch?url=")===0)return;' +
    'if(/^(javascript:|mailto:|tel:)/i.test(raw))return;' +
    'a.setAttribute("href",px(raw));' +
    '},true);' +
    // 拦截表单提交
    'document.addEventListener("submit",function(e){' +
    'var f=e.target;' +
    'if(!f||!f.getAttribute)return;' +
    'var action=f.getAttribute("action")||BASE;' +
    'if(action.indexOf("/fetch?url=")===0)return;' +
    'f.setAttribute("action",px(action));' +
    '},true);' +
    '})();' +
    '</script>'
  );
}

// 重写 HTML 内容
function rewriteHtml(html, baseUrl) {
  // 去掉可能影响代理的 <base> 和 meta CSP / X-Frame-Options
  html = html.replace(/<base\b[^>]*>/gi, '');
  html = html.replace(/<meta[^>]+http-equiv\s*=\s*['"]?(content-security-policy|refresh)['"]?[^>]*>/gi, '');

  // 重写常见 URL 属性
  html = html.replace(
    /\b(href|src|action|poster|data-src)\s*=\s*(['"])([^'"]*)\2/gi,
    (match, attr, quote, val) => {
      return `${attr}=${quote}${toProxyUrl(val, baseUrl)}${quote}`;
    }
  );

  // 重写 srcset
  html = html.replace(
    /\b(srcset)\s*=\s*(['"])([^'"]*)\2/gi,
    (match, attr, quote, val) => {
      return `${attr}=${quote}${rewriteSrcset(val, baseUrl)}${quote}`;
    }
  );

  // 重写内联 <style> 里的 url(...)
  html = html.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (match, open, css, close) => open + rewriteCss(css, baseUrl) + close
  );

  // 重写行内 style="..." 里的 url(...)
  html = html.replace(
    /\bstyle\s*=\s*(['"])([^'"]*)\1/gi,
    (match, quote, css) => `style=${quote}${rewriteCss(css, baseUrl)}${quote}`
  );

  // 在 <head> 最前面注入前端拦截脚本
  const injected = getInjectedScript(baseUrl);
  if (/<head[^>]*>/i.test(html)) {
    html = html.replace(/<head[^>]*>/i, (m) => m + injected);
  } else if (/<html[^>]*>/i.test(html)) {
    html = html.replace(/<html[^>]*>/i, (m) => m + '<head>' + injected + '</head>');
  } else {
    html = injected + html;
  }

  return html;
}

// 首页：输入网址后在新标签页打开代理结果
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
      font-family: system-ui, -apple-system, sans-serif;
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 100vh;
      background: #111827;
      color: #f9fafb;
    }
    .card {
      width: 90%;
      max-width: 540px;
      padding: 28px;
      border-radius: 12px;
      background: #1f2937;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.35);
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
      outline: none;
    }
    input:focus { border-color: #3b82f6; }
    button {
      padding: 10px 18px;
      border-radius: 8px;
      border: none;
      background: #2563eb;
      color: #fff;
      cursor: pointer;
      font-size: 14px;
      white-space: nowrap;
    }
    button:hover { background: #1d4ed8; }
    p { margin: 14px 0 0; font-size: 12px; color: #9ca3af; }
  </style>
</head>
<body>
  <div class="card">
    <h1>网页代理</h1>
    <form id="proxyForm">
      <input id="urlInput" type="text" placeholder="输入网址，例如 https://example.com" required />
      <button type="submit">新标签页打开</button>
    </form>
    <p>已启用服务端 URL 重写与前端 fetch/XHR/跳转拦截</p>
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

// 核心代理路由（支持 GET / POST / PUT / DELETE 等）
app.all('/fetch', async (req, res) => {
  const targetUrl = req.query.url;
  if (!targetUrl || !isSafeUrl(targetUrl)) {
    return res.status(400).send('无效或不允许访问的网址');
  }

  try {
    const parsedTarget = new URL(targetUrl);
    const forwardHeaders = {
      'User-Agent': req.headers['user-agent'] || 'Mozilla/5.0',
      Accept: req.headers['accept'] || '*/*',
      'Accept-Language': req.headers['accept-language'] || 'zh-CN,zh;q=0.9,en;q=0.8',
      Referer: parsedTarget.origin + '/',
    };
    if (req.headers['content-type']) {
      forwardHeaders['Content-Type'] = req.headers['content-type'];
    }

    const fetchOptions = {
      method: req.method,
      headers: forwardHeaders,
      redirect: 'manual', // 手动处理重定向，确保跳转后依然走代理
    };

    if (!['GET', 'HEAD'].includes(req.method) && req.body && req.body.length > 0) {
      fetchOptions.body = req.body;
    }

    const response = await fetch(targetUrl, fetchOptions);

    // 处理 3xx 重定向
    const location = response.headers.get('location');
    if (location && response.status >= 300 && response.status < 400) {
      const nextUrl = new URL(location, targetUrl).href;
      return res.redirect(response.status, '/fetch?url=' + encodeURIComponent(nextUrl));
    }

    const contentType = response.headers.get('content-type') || 'application/octet-stream';
    res.status(response.status);
    res.setHeader('Content-Type', contentType);
    // 允许跨域读取并移除限制嵌入的头
    res.setHeader('Access-Control-Allow-Origin', '*');

    if (contentType.includes('text/html')) {
      const html = await response.text();
      return res.send(rewriteHtml(html, targetUrl));
    }

    if (contentType.includes('text/css')) {
      const css = await response.text();
      return res.send(rewriteCss(css, targetUrl));
    }

    // 其他资源（JS、图片、字体、音视频等）直接流式转发，节省内存并提升速度
    if (response.body) {
      Readable.fromWeb(response.body).pipe(res);
    } else {
      res.end();
    }
  } catch (err) {
    console.error('代理请求失败:', targetUrl, err.message);
    if (!res.headersSent) {
      res.status(502).send('连接目标网站失败：' + err.message);
    }
  }
});

app.listen(PORT, () => {
  console.log(`代理服务已启动，端口：${PORT}`);
});
