const express = require('express');
const cheerio = require('cheerio');
const dns = require('dns').promises;
const net = require('net');

const app = express();
const PORT = process.env.PORT || 3000;
const PROXY_PREFIX = '/proxy?url=';

// 接收原始请求体，便于完整转发 POST/PUT 等数据
app.use(express.raw({ type: '*/*', limit: '20mb' }));

// 允许跨域调用（按需使用）
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// 基础 SSRF 防护：拦截本地及内网 IP，避免代理被滥用访问内部服务
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (lower.startsWith('fe80:')) return true;
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice(7);
      if (net.isIPv4(mapped)) return isPrivateIp(mapped);
    }
    return false;
  }
  return true;
}

function normalizeUrl(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) throw new Error('请输入目标网址');
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  return new URL(withProto).toString();
}

async function assertSafeUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('仅支持 http:// 或 https:// 协议');
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new Error('禁止访问本地或内网 IP 地址');
    }
  } else {
    const records = await dns.lookup(hostname, { all: true });
    if (!records.length) throw new Error('域名解析失败');
    for (const r of records) {
      if (isPrivateIp(r.address)) {
        throw new Error('目标域名解析到了内网地址，已拦截');
      }
    }
  }
  return parsed;
}

function toProxyUrl(raw, baseUrl) {
  if (!raw || typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.startsWith('#') ||
    trimmed.startsWith(PROXY_PREFIX) ||
    /^(javascript|mailto|tel|data|blob):/i.test(trimmed)
  ) {
    return raw;
  }
  try {
    const abs = new URL(trimmed, baseUrl).toString();
    if (!/^https?:\/\//i.test(abs)) return raw;
    return `${PROXY_PREFIX}${encodeURIComponent(abs)}`;
  } catch {
    return raw;
  }
}

function rewriteSrcset(srcset, baseUrl) {
  if (!srcset) return srcset;
  return srcset
    .split(',')
    .map((part) => {
      const trimmed = part.trim();
      if (!trimmed) return '';
      const idx = trimmed.search(/\s/);
      if (idx === -1) return toProxyUrl(trimmed, baseUrl);
      return `${toProxyUrl(trimmed.slice(0, idx), baseUrl)}${trimmed.slice(idx)}`;
    })
    .join(', ');
}

function rewriteCss(css, baseUrl) {
  if (!css) return css;
  let out = css.replace(
    /@import\s+(["'])([^"']+)\1/gi,
    (_, quote, url) => `@import ${quote}${toProxyUrl(url, baseUrl)}${quote}`
  );
  out = out.replace(
    /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi,
    (_, quote, url) => `url(${quote}${toProxyUrl(url, baseUrl)}${quote})`
  );
  return out;
}

function decodeHtml(buffer, contentType) {
  let charset = 'utf-8';
  const match = contentType.match(/charset=([^\s;]+)/i);
  if (match) {
    charset = match[1].replace(/['"]/g, '').trim().toLowerCase();
  }
  try {
    return new TextDecoder(charset).decode(buffer);
  } catch {
    return buffer.toString('utf8');
  }
}

function rewriteHtml(html, targetUrl) {
  const $ = cheerio.load(html);

  // 如果存在 <base>，先以其作为相对路径基准，再移除它避免冲突
  let effectiveBase = targetUrl;
  const baseHref = $('base[href]').first().attr('href');
  if (baseHref) {
    try {
      effectiveBase = new URL(baseHref, targetUrl).toString();
    } catch {}
  }
  $('base').remove();

  // 更新 meta charset 与处理 CSP/meta refresh
  $('meta[charset]').attr('charset', 'utf-8');
  $('meta[http-equiv]').each((_, el) => {
    const equiv = ($(el).attr('http-equiv') || '').toLowerCase();
    if (equiv === 'content-security-policy') {
      $(el).remove();
    } else if (equiv === 'content-type') {
      $(el).attr('content', 'text/html; charset=utf-8');
    } else if (equiv === 'refresh') {
      const content = $(el).attr('content');
      if (content) {
        const m = content.match(/^(\s*\d+\s*;\s*url\s*=\s*)(.+)$/i);
        if (m) {
          const rawUrl = m[2].trim().replace(/^['"]|['"]$/g, '');
          $(el).attr('content', `${m[1]}${toProxyUrl(rawUrl, effectiveBase)}`);
        }
      }
    }
  });

  // 重写常见 URL 属性
  const urlAttrs = [
    ['a[href], area[href], link[href]', 'href'],
    ['img[src], script[src], iframe[src], source[src], audio[src], video[src], embed[src]', 'src'],
    ['object[data]', 'data'],
    ['form[action]', 'action'],
    ['img[data-src], source[data-src]', 'data-src'],
    ['video[poster]', 'poster'],
  ];

  for (const [selector, attr] of urlAttrs) {
    $(selector).each((_, el) => {
      const val = $(el).attr(attr);
      if (val) $(el).attr(attr, toProxyUrl(val, effectiveBase));
    });
  }

  // 重写 srcset
  $('img[srcset], source[srcset]').each((_, el) => {
    const val = $(el).attr('srcset');
    if (val) $(el).attr('srcset', rewriteSrcset(val, effectiveBase));
  });

  // 移除 SRI 校验，防止代理资源被浏览器拦截
  $('[integrity]').removeAttr('integrity');

  // 重写内联 style 属性和 <style> 标签
  $('[style]').each((_, el) => {
    const style = $(el).attr('style');
    if (style) $(el).attr('style', rewriteCss(style, effectiveBase));
  });
  $('style').each((_, el) => {
    const css = $(el).text();
    if (css) $(el).text(rewriteCss(css, effectiveBase));
  });

  // 注入轻量脚本，拦截动态 fetch / XHR / window.open 以及 GET 表单提交
  const safeBaseJson = JSON.stringify(effectiveBase).replace(/</g, '\\u003c');
  const injectScript = `<script>
(function() {
  var BASE = ${safeBaseJson};
  var PREFIX = '${PROXY_PREFIX}';

  function wrap(u) {
    if (u == null) return u;
    var s = String(u).trim();
    if (!s || s.startsWith('#') || s.startsWith(PREFIX) || /^(javascript|mailto|tel|data|blob):/i.test(s)) {
      return u;
    }
    try {
      var abs = new URL(s, BASE).toString();
      if (/^https?:\\/\\//i.test(abs)) {
        return PREFIX + encodeURIComponent(abs);
      }
    } catch (e) {}
    return u;
  }

  var origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function(input, init) {
      if (typeof input === 'string' || input instanceof URL) {
        return origFetch.call(this, wrap(input), init);
      }
      if (input && typeof input === 'object' && input.url) {
        try {
          var wrappedUrl = wrap(input.url);
          if (wrappedUrl !== input.url) {
            return origFetch.call(this, new Request(wrappedUrl, input), init);
          }
        } catch (e) {}
      }
      return origFetch.call(this, input, init);
    };
  }

  var origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url) {
    var args = Array.prototype.slice.call(arguments);
    args[1] = wrap(url);
    return origOpen.apply(this, args);
  };

  var origWinOpen = window.open;
  window.open = function(url, target, features) {
    return origWinOpen.call(this, wrap(url), target, features);
  };

  document.addEventListener('submit', function(e) {
    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    var method = (form.getAttribute('method') || 'GET').toUpperCase();
    if (method !== 'GET') return;
    e.preventDefault();
    var action = form.getAttribute('action') || BASE;
    if (action.startsWith(PREFIX)) {
      try {
        action = decodeURIComponent(action.slice(PREFIX.length));
      } catch (err) {}
    }
    try {
      var target = new URL(action, BASE);
      target.search = '';
      var fd = new FormData(form);
      fd.forEach(function(val, key) {
        target.searchParams.append(key, String(val));
      });
      window.location.href = PREFIX + encodeURIComponent(target.toString());
    } catch (err) {}
  }, true);
})();
</script>`;

  if ($('head').length) {
    $('head').prepend(injectScript);
  } else {
    $.root().prepend(injectScript);
  }

  return $.html();
}

// 首页输入界面
app.get('/', (req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>简易网页代理</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #0f172a;
      color: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .card {
      width: min(92vw, 560px);
      background: #1e293b;
      padding: 28px;
      border-radius: 16px;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.35);
    }
    h1 { margin: 0 0 8px; font-size: 22px; }
    p { margin: 0 0 20px; color: #94a3b8; font-size: 14px; }
    form { display: flex; gap: 10px; }
    input {
      flex: 1;
      padding: 12px 14px;
      border-radius: 10px;
      border: 1px solid #334155;
      background: #0f172a;
      color: #f8fafc;
      font-size: 15px;
      outline: none;
    }
    input:focus { border-color: #38bdf8; }
    button {
      padding: 12px 20px;
      border: none;
      border-radius: 10px;
      background: #0ea5e9;
      color: #fff;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: #0284c7; }
    .tip { margin-top: 14px; font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <div class="card">
    <h1>简易网页代理</h1>
    <p>输入要访问的网址，将通过服务器代理转发并打开。</p>
    <form action="/proxy" method="GET">
      <input type="text" name="url" placeholder="例如: https://example.com" required autofocus />
      <button type="submit">访问</button>
    </form>
    <div class="tip">直接调用接口格式：<code>/proxy?url=https%3A%2F%2Fexample.com</code></div>
  </div>
</body>
</html>`);
});

const SKIP_REQ_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'content-length',
  'accept-encoding',
  'transfer-encoding',
  'upgrade',
  'proxy-connection',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'sec-fetch-user',
]);

const SKIP_RES_HEADERS = new Set([
  'content-encoding',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'strict-transport-security',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'set-cookie',
]);

// 核心代理路由
app.all('/proxy', async (req, res) => {
  let targetUrl;
  let parsedUrl;
  try {
    targetUrl = normalizeUrl(req.query.url);
    parsedUrl = await assertSafeUrl(targetUrl);
  } catch (err) {
    return res.status(400).send(`请求地址无效: ${err.message}`);
  }

  const upstreamHeaders = {};
  for (const [key, val] of Object.entries(req.headers)) {
    const lower = key.toLowerCase();
    if (SKIP_REQ_HEADERS.has(lower) || val === undefined) continue;
    upstreamHeaders[key] = Array.isArray(val) ? val.join(', ') : val;
  }

  const method = req.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  if (hasBody || req.headers.origin) {
    upstreamHeaders['origin'] = parsedUrl.origin;
  }
  upstreamHeaders['referer'] = `${parsedUrl.origin}/`;

  const body =
    hasBody && Buffer.isBuffer(req.body) && req.body.length > 0 ? req.body : undefined;

  try {
    const upstreamRes = await fetch(targetUrl, {
      method,
      headers: upstreamHeaders,
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(20000),
    });

    // 处理 3xx 重定向，保持继续走代理
    const location = upstreamRes.headers.get('location');
    if (upstreamRes.status >= 300 && upstreamRes.status < 400 && location) {
      res.status(upstreamRes.status);
      res.setHeader('Location', toProxyUrl(location, targetUrl));
      return res.end();
    }

    // 透传安全的响应头
    upstreamRes.headers.forEach((value, key) => {
      if (!SKIP_RES_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });

    // 重写 Cookie 属性以便本地 HTTP 环境正常接收
    const rawCookies =
      typeof upstreamRes.headers.getSetCookie === 'function'
        ? upstreamRes.headers.getSetCookie()
        : upstreamRes.headers.get('set-cookie')
          ? [upstreamRes.headers.get('set-cookie')]
          : [];
    if (rawCookies.length) {
      const rewrittenCookies = rawCookies.map((c) =>
        c
          .replace(/;\s*Domain=[^;]*/gi, '')
          .replace(/;\s*Secure\b/gi, '')
          .replace(/;\s*SameSite=None\b/gi, '; SameSite=Lax')
          .replace(/;\s*Path=[^;]*/gi, '; Path=/proxy')
      );
      res.setHeader('Set-Cookie', rewrittenCookies);
    }

    const status = upstreamRes.status;
    if (method === 'HEAD' || status === 204 || status === 304) {
      return res.status(status).end();
    }

    const contentType = (upstreamRes.headers.get('content-type') || '').toLowerCase();
    const buffer = Buffer.from(await upstreamRes.arrayBuffer());

    res.status(status);
    if (contentType.includes('text/html')) {
      const html = decodeHtml(buffer, contentType);
      const rewritten = rewriteHtml(html, targetUrl);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(rewritten);
    }
    if (contentType.includes('text/css')) {
      const css = buffer.toString('utf8');
      res.setHeader('Content-Type', 'text/css; charset=utf-8');
      return res.send(rewriteCss(css, targetUrl));
    }

    return res.send(buffer);
  } catch (err) {
    return res.status(502).send(`代理请求失败: ${err.message}`);
  }
});

app.listen(PORT, () => {
  console.log(`网页代理已启动: http://localhost:${PORT}`);
});
