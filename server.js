const express = require('express');
const cheerio = require('cheerio');
const dns = require('dns').promises;
const net = require('net');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const PROXY_PREFIX = '/p/';
const LEGACY_PREFIX = '/proxy?url=';

// 自定义光标配置（按需微调）
const CURSOR_ROUTE = '/__proxy_cursor';
const CURSOR_SIZE = 36;       // 光标显示宽高（像素）
const CURSOR_HOTSPOT_X = 10;  // 点击尖端 X 偏移（对应镐子左上角蓝色尖端）
const CURSOR_HOTSPOT_Y = 6;   // 点击尖端 Y 偏移
const CURSOR_CANDIDATES = [
  'image.png',
  'cursor.webp',
  'cursor.gif',
  'cursor.svg',
  'cursor.cur',
  'cursor.jpg',
  'cursor.jpeg',
  'images (18).jpeg',
];

function findCursorFile() {
  for (const name of CURSOR_CANDIDATES) {
    const fullPath = path.join(__dirname, name);
    if (fs.existsSync(fullPath)) return fullPath;
  }
  return null;
}

// 生成自定义光标注入脚本（首页与所有被代理网页共用）
function buildCursorScript() {
  return `<script>
(function() {
  if (window.__proxyCursorInstalled) return;
  window.__proxyCursorInstalled = true;

  var SRC = '${CURSOR_ROUTE}';
  var SIZE = ${CURSOR_SIZE};
  var HX = ${CURSOR_HOTSPOT_X};
  var HY = ${CURSOR_HOTSPOT_Y};
  var enabled = false;
  var mounted = false;
  var wrapEl = null;
  var imgEl = null;
  var hideStyleEl = null;

  function ensureStyles() {
    if (document.getElementById('__proxy_cursor_base_style')) return;
    var baseStyle = document.createElement('style');
    baseStyle.id = '__proxy_cursor_base_style';
    baseStyle.textContent =
      '#__proxy_cursor_wrap{' +
        'position:fixed !important;left:0 !important;top:0 !important;' +
        'width:' + SIZE + 'px !important;height:' + SIZE + 'px !important;' +
        'margin:0 !important;padding:0 !important;border:0 !important;' +
        'background:transparent !important;pointer-events:none !important;' +
        'user-select:none !important;-webkit-user-select:none !important;' +
        'opacity:1 !important;visibility:visible !important;' +
        'z-index:2147483647 !important;will-change:transform !important;' +
      '}' +
      '#__proxy_cursor_img{' +
        'display:block !important;' +
        'width:' + SIZE + 'px !important;height:' + SIZE + 'px !important;' +
        'max-width:none !important;max-height:none !important;' +
        'margin:0 !important;padding:0 !important;border:0 !important;' +
        'border-radius:0 !important;box-shadow:none !important;' +
        'background:transparent !important;object-fit:contain !important;' +
        'image-rendering:pixelated !important;' +
        'opacity:1 !important;visibility:visible !important;' +
        'transform-origin:' + HX + 'px ' + HY + 'px !important;' +
        'transition:transform 0.06s ease-out !important;' +
        'pointer-events:none !important;' +
      '}';
    (document.head || document.documentElement).appendChild(baseStyle);
  }

  function enableNativeHide() {
    if (enabled) return;
    enabled = true;
    hideStyleEl = document.getElementById('__proxy_cursor_hide_style');
    if (!hideStyleEl) {
      hideStyleEl = document.createElement('style');
      hideStyleEl.id = '__proxy_cursor_hide_style';
      hideStyleEl.textContent = 'html,body,*,*::before,*::after{cursor:none !important;}';
      (document.head || document.documentElement).appendChild(hideStyleEl);
    }
  }

  function hideCursor() {
    if (wrapEl) wrapEl.style.setProperty('display', 'none', 'important');
  }

  function moveCursor(e) {
    if (!enabled || !wrapEl) return;
    if (e.pointerType && e.pointerType !== 'mouse' && e.pointerType !== 'pen') {
      hideCursor();
      return;
    }
    wrapEl.style.setProperty('display', 'block', 'important');
    wrapEl.style.setProperty(
      'transform',
      'translate3d(' + (e.clientX - HX) + 'px,' + (e.clientY - HY) + 'px,0)',
      'important'
    );
  }

  function pressCursor() {
    if (enabled && imgEl) {
      imgEl.style.setProperty('transform', 'rotate(-18deg)', 'important');
    }
  }

  function releaseCursor() {
    if (imgEl) {
      imgEl.style.setProperty('transform', 'rotate(0deg)', 'important');
    }
  }

  function mount() {
    if (mounted || !document.documentElement) return;
    mounted = true;
    ensureStyles();

    wrapEl = document.createElement('div');
    wrapEl.id = '__proxy_cursor_wrap';
    wrapEl.setAttribute('aria-hidden', 'true');
    wrapEl.style.setProperty('display', 'none', 'important');

    imgEl = document.createElement('img');
    imgEl.id = '__proxy_cursor_img';
    imgEl.alt = '';
    imgEl.draggable = false;
    imgEl.addEventListener('load', enableNativeHide);
    imgEl.addEventListener('error', function() {
      enabled = false;
      if (hideStyleEl && hideStyleEl.parentNode) hideStyleEl.parentNode.removeChild(hideStyleEl);
      if (wrapEl && wrapEl.parentNode) wrapEl.parentNode.removeChild(wrapEl);
    });
    imgEl.src = SRC;

    wrapEl.appendChild(imgEl);
    document.documentElement.appendChild(wrapEl);
    if (imgEl.complete && imgEl.naturalWidth > 0) enableNativeHide();

    window.addEventListener('pointermove', moveCursor, { passive: true, capture: true });
    window.addEventListener('mousemove', moveCursor, { passive: true, capture: true });
    window.addEventListener('mousedown', pressCursor, { passive: true, capture: true });
    window.addEventListener('mouseup', releaseCursor, { passive: true, capture: true });
    document.documentElement.addEventListener('mouseleave', hideCursor, true);
    window.addEventListener('blur', function() {
      releaseCursor();
      hideCursor();
    });
  }

  if (document.documentElement) {
    mount();
  } else {
    document.addEventListener('DOMContentLoaded', mount, { once: true });
  }
})();
</script>`;
}

// 接收原始请求体，便于完整转发 POST/PUT 等数据
app.use(express.raw({ type: '*/*', limit: '20mb' }));

// 允许跨域调用
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// 输出自定义光标图片
app.get(CURSOR_ROUTE, (req, res) => {
  const filePath = findCursorFile();
  if (!filePath) {
    return res.status(404).send('未找到光标图片，请将 images (18).jpeg 或 cursor.png 放到 server.js 同目录');
  }
  if (filePath.toLowerCase().endsWith('.cur')) {
    res.setHeader('Content-Type', 'image/x-icon');
  }
  res.setHeader('Cache-Control', 'no-cache');
  return res.sendFile(filePath);
});

// 使用 Base64URL 编码网址，避免百分号编码冲突或参数截断
function encodeTarget(url) {
  return Buffer.from(url, 'utf8').toString('base64url');
}

function decodeTarget(encoded) {
  if (!encoded || typeof encoded !== 'string' || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    return '';
  }
  try {
    const decoded = Buffer.from(encoded, 'base64url').toString('utf8');
    const parsed = new URL(decoded);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.toString();
  } catch {
    return '';
  }
}

function extractRawUrlParam(originalUrl) {
  const qIdx = originalUrl.indexOf('?');
  if (qIdx === -1) return '';
  const rawQuery = originalUrl.slice(qIdx + 1).split('#')[0];
  const match = rawQuery.match(/(?:^|&)url=(.*)$/i);
  if (!match) return '';
  const val = match[1];
  return /^https?:\/\//i.test(val) ? val : val.split('&')[0];
}

function extractProxyTargetFromUrl(urlStr, expectedHost) {
  try {
    const u = new URL(urlStr);
    if (expectedHost && u.host !== expectedHost) return '';
    if (u.pathname.startsWith(PROXY_PREFIX)) {
      const enc = u.pathname.slice(PROXY_PREFIX.length).split('/')[0];
      return decodeTarget(enc) || '';
    }
    if (u.pathname === '/proxy') {
      const raw = extractRawUrlParam(u.pathname + u.search);
      return raw ? normalizeUrl(raw) : '';
    }
  } catch {}
  return '';
}

function getCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      const val = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return '';
}

// 基础 SSRF 防护：拦截本地及内网 IP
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
  let trimmed = (typeof raw === 'string' ? raw : '').trim();
  if (!trimmed) throw new Error('请输入目标网址');
  for (let i = 0; i < 3 && /^https?%25?3a/i.test(trimmed); i++) {
    try {
      const next = decodeURIComponent(trimmed);
      if (next === trimmed) break;
      trimmed = next.trim();
    } catch {
      break;
    }
  }
  trimmed = trimmed.replace(/^[\u200B-\u200D\uFEFF]+/, '');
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

function mergeIncomingQuery(targetUrl, originalUrl) {
  const qIdx = originalUrl.indexOf('?');
  if (qIdx === -1) return targetUrl;
  const rawQuery = originalUrl.slice(qIdx + 1).split('#')[0];
  if (!rawQuery) return targetUrl;
  const parsed = new URL(targetUrl);
  const incoming = new URLSearchParams(rawQuery);
  const keys = new Set(incoming.keys());
  for (const k of keys) {
    parsed.searchParams.delete(k);
  }
  for (const [k, v] of incoming.entries()) {
    parsed.searchParams.append(k, v);
  }
  return parsed.toString();
}

function toProxyUrl(raw, baseUrl) {
  if (!raw || typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.startsWith('#') ||
    trimmed.startsWith(CURSOR_ROUTE) ||
    trimmed.startsWith(PROXY_PREFIX) ||
    trimmed.startsWith(LEGACY_PREFIX) ||
    /^(javascript|mailto|tel|data|blob):/i.test(trimmed)
  ) {
    return raw;
  }
  try {
    const abs = new URL(trimmed, baseUrl).toString();
    if (!/^https?:\/\//i.test(abs)) return raw;
    return `${PROXY_PREFIX}${encodeTarget(abs)}`;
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

// 优先读取 HTTP 头中的 charset；缺失时探测 HTML <meta charset>（兼容 GBK/GB2312 等）
function decodeText(buffer, contentType, sniffHtmlCharset = false) {
  let charset = '';
  const match = contentType.match(/charset=([^\s;]+)/i);
  if (match) {
    charset = match[1].replace(/['"]/g, '').trim().toLowerCase();
  }
  if (!charset && sniffHtmlCharset) {
    const head = buffer.subarray(0, 2048).toString('latin1');
    const meta1 = head.match(/<meta[^>]+charset=["']?\s*([a-zA-Z0-9_-]+)/i);
    const meta2 = head.match(/content=["'][^"']*charset=([a-zA-Z0-9_-]+)/i);
    charset = ((meta1 && meta1[1]) || (meta2 && meta2[1]) || '').toLowerCase();
  }
  if (!charset) charset = 'utf-8';
  try {
    return new TextDecoder(charset).decode(buffer);
  } catch {
    return buffer.toString('utf8');
  }
}

function rewriteHtml(html, targetUrl) {
  const $ = cheerio.load(html);

  let effectiveBase = targetUrl;
  const baseHref = $('base[href]').first().attr('href');
  if (baseHref) {
    try {
      effectiveBase = new URL(baseHref, targetUrl).toString();
    } catch {}
  }
  $('base').remove();

  $('meta[name="referrer"]').remove();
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

  // 跳转链接走代理并在新标签页打开
  $('a[href], area[href]').each((_, el) => {
    const val = $(el).attr('href');
    if (!val) return;
    const rewritten = toProxyUrl(val, effectiveBase);
    $(el).attr('href', rewritten);
    if (typeof rewritten === 'string' && rewritten.startsWith(PROXY_PREFIX)) {
      $(el).attr('target', '_blank').attr('rel', 'noopener');
    }
  });

  const urlAttrs = [
    ['link[href]', 'href'],
    ['img[src], script[src], iframe[src], source[src], audio[src], video[src], embed[src]', 'src'],
    ['object[data]', 'data'],
    ['form[action]', 'action'],
    ['button[formaction], input[formaction]', 'formaction'],
    ['img[data-src], source[data-src]', 'data-src'],
    ['video[poster]', 'poster'],
  ];

  for (const [selector, attr] of urlAttrs) {
    $(selector).each((_, el) => {
      const val = $(el).attr(attr);
      if (val) $(el).attr(attr, toProxyUrl(val, effectiveBase));
    });
  }

  $('form').each((_, el) => {
    if (!$(el).attr('action')) {
      $(el).attr('action', toProxyUrl(effectiveBase, effectiveBase));
    }
  });

  $('img[srcset], source[srcset]').each((_, el) => {
    const val = $(el).attr('srcset');
    if (val) $(el).attr('srcset', rewriteSrcset(val, effectiveBase));
  });

  $('[integrity]').removeAttr('integrity');

  $('[style]').each((_, el) => {
    const style = $(el).attr('style');
    if (style) $(el).attr('style', rewriteCss(style, effectiveBase));
  });
  $('style').each((_, el) => {
    const css = $(el).text();
    if (css) $(el).text(rewriteCss(css, effectiveBase));
  });

  const safeBaseJson = JSON.stringify(effectiveBase).replace(/</g, '\\u003c');
  const injectScript = `<script>
(function() {
  var BASE = ${safeBaseJson};
  var ORIG = window.location.origin;
  var PREFIX = '${PROXY_PREFIX}';
  var LEGACY = '${LEGACY_PREFIX}';
  var CURSOR_ROUTE = '${CURSOR_ROUTE}';
  var ORIGIN_PREFIX = ORIG + PREFIX;
  var ORIGIN_LEGACY = ORIG + LEGACY;

  function b64urlEncode(str) {
    var bytes = new TextEncoder().encode(str);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  }

  function b64urlDecode(enc) {
    var s = enc.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  function wrap(u) {
    if (u == null) return u;
    var s = String(u).trim();
    if (!s || s.startsWith('#') || /^(javascript|mailto|tel|data|blob):/i.test(s)) {
      return u;
    }
    if (s.startsWith(CURSOR_ROUTE) || s.startsWith(ORIG + CURSOR_ROUTE)) return s;
    if (s.startsWith(PREFIX)) return s;
    if (s.startsWith(ORIGIN_PREFIX)) return s.slice(ORIG.length);
    if (s.startsWith(LEGACY) || s.startsWith(ORIGIN_LEGACY)) {
      var raw = unwrap(s);
      if (raw && /^https?:\\/\\//i.test(raw)) return PREFIX + b64urlEncode(raw);
      return s;
    }
    if (s.startsWith(ORIG + '/')) {
      s = s.slice(ORIG.length);
    }
    try {
      var abs = new URL(s, BASE).toString();
      if (/^https?:\\/\\//i.test(abs)) {
        return PREFIX + b64urlEncode(abs);
      }
    } catch (e) {}
    return u;
  }

  function unwrap(s) {
    if (!s) return s;
    var str = String(s).trim();
    if (str.startsWith(ORIGIN_PREFIX)) str = str.slice(ORIG.length);
    if (str.startsWith(PREFIX)) {
      try {
        return b64urlDecode(str.slice(PREFIX.length).split('?')[0].split('#')[0]);
      } catch (e) {}
    }
    if (str.startsWith(ORIGIN_LEGACY)) str = str.slice(ORIG.length);
    if (str.startsWith(LEGACY)) {
      var raw = str.slice(LEGACY.length);
      for (var i = 0; i < 3 && /^https?%25?3a/i.test(raw); i++) {
        try {
          raw = decodeURIComponent(raw);
        } catch (e) {
          break;
        }
      }
      return raw;
    }
    return str;
  }

  function patchLinkEl(el) {
    if (!el || el.nodeType !== 1 || !el.getAttribute) return;
    var tag = (el.tagName || '').toUpperCase();
    if (tag === 'A' || tag === 'AREA') {
      var raw = el.getAttribute('href');
      if (!raw) return;
      var wrapped = wrap(raw);
      if (wrapped && wrapped !== raw) el.setAttribute('href', wrapped);
      if (typeof wrapped === 'string' && wrapped.startsWith(PREFIX)) {
        if (el.getAttribute('target') !== '_blank') el.setAttribute('target', '_blank');
        if (el.getAttribute('rel') !== 'noopener') el.setAttribute('rel', 'noopener');
      }
    } else if (tag === 'FORM') {
      var action = el.getAttribute('action');
      if (action) {
        var wAction = wrap(action);
        if (wAction && wAction !== action) el.setAttribute('action', wAction);
      } else {
        el.setAttribute('action', wrap(BASE));
      }
    } else if (tag === 'BUTTON' || tag === 'INPUT') {
      var fa = el.getAttribute('formaction');
      if (fa) {
        var wFa = wrap(fa);
        if (wFa && wFa !== fa) el.setAttribute('formaction', wFa);
      }
    }
  }

  function scanNode(node) {
    if (!node || node.nodeType !== 1) return;
    patchLinkEl(node);
    if (node.querySelectorAll) {
      var els = node.querySelectorAll('a[href], area[href], form, button[formaction], input[formaction]');
      for (var i = 0; i < els.length; i++) patchLinkEl(els[i]);
    }
  }

  if (window.MutationObserver && document.documentElement) {
    var observer = new MutationObserver(function(mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'attributes') {
          patchLinkEl(m.target);
        } else if (m.type === 'childList') {
          for (var j = 0; j < m.addedNodes.length; j++) scanNode(m.addedNodes[j]);
        }
      }
    });
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['href', 'action', 'formaction']
    });
  }

  function onLinkClick(e) {
    var target = e.target;
    if (!target || !target.closest) return;
    var link = target.closest('a[href], area[href]');
    if (link) patchLinkEl(link);
  }
  document.addEventListener('click', onLinkClick, true);
  document.addEventListener('auxclick', onLinkClick, true);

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
    var u = (url == null || url === '' || url === 'about:blank') ? url : wrap(url);
    return origWinOpen.call(this, u, target, features);
  };

  if (window.history) {
    ['pushState', 'replaceState'].forEach(function(fnName) {
      var origFn = window.history[fnName];
      if (!origFn) return;
      window.history[fnName] = function(state, title, url) {
        var nextUrl = (url == null || url === '') ? url : wrap(url);
        return origFn.call(this, state, title, nextUrl);
      };
    });
  }

  document.addEventListener('submit', function(e) {
    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    var submitter = e.submitter;
    var method = ((submitter && submitter.getAttribute('formmethod')) || form.getAttribute('method') || 'GET').toUpperCase();
    var rawAction = (submitter && submitter.getAttribute('formaction')) || form.getAttribute('action') || BASE;
    var formTarget = (submitter && submitter.getAttribute('formtarget')) || form.getAttribute('target') || '';

    if (method !== 'GET') {
      var wrappedAction = wrap(rawAction);
      if (submitter && submitter.hasAttribute('formaction')) {
        submitter.setAttribute('formaction', wrappedAction);
      } else {
        form.setAttribute('action', wrappedAction);
      }
      return;
    }

    e.preventDefault();
    var actionUrl = unwrap(rawAction);
    try {
      var target = new URL(actionUrl, BASE);
      var fd = new FormData(form);
      if (submitter && submitter.name) {
        fd.append(submitter.name, submitter.value || '');
      }
      var replaced = new Set();
      fd.forEach(function(val, key) {
        if (typeof val === 'string') {
          if (!replaced.has(key)) {
            target.searchParams.delete(key);
            replaced.add(key);
          }
          target.searchParams.append(key, val);
        }
      });
      var finalUrl = PREFIX + b64urlEncode(target.toString());
      if (formTarget === '_blank') {
        window.open(finalUrl, '_blank', 'noopener');
      } else {
        window.location.href = finalUrl;
      }
    } catch (err) {}
  }, true);
})();
</script>${buildCursorScript()}`;

  if ($('head').length) {
    $('head').prepend(injectScript);
  } else {
    $.root().prepend(injectScript);
  }

  return $.html();
}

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
  ${buildCursorScript()}
</head>
<body>
  <div class="card">
    <h1>简易网页代理</h1>
    <p>输入要访问的网址，将在新标签页通过服务器代理打开。</p>
    <form id="proxyForm" action="/proxy" method="GET" target="_blank" rel="noopener">
      <input id="urlInput" type="text" name="url" placeholder="例如: https://example.com" required autofocus />
      <button type="submit">访问</button>
    </form>
    <div class="tip">新地址格式：<code>/p/Base64URL编码</code>（自动转换，也兼容 <code>/proxy?url=网址</code>）</div>
  </div>
  <script>
    function b64urlEncode(str) {
      var bytes = new TextEncoder().encode(str);
      var bin = '';
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
    }
    document.getElementById('proxyForm').addEventListener('submit', function(e) {
      e.preventDefault();
      var raw = (document.getElementById('urlInput').value || '').trim();
      for (var i = 0; i < 3 && /^https?%25?3a/i.test(raw); i++) {
        try {
          var next = decodeURIComponent(raw);
          if (next === raw) break;
          raw = next.trim();
        } catch (err) { break; }
      }
      if (!raw) return;
      var full = /^https?:\\/\\//i.test(raw) ? raw : 'https://' + raw;
      try {
        var parsed = new URL(full).toString();
        window.open('/p/' + b64urlEncode(parsed), '_blank', 'noopener');
      } catch (err) {
        alert('请输入有效的网址，例如 https://example.com');
      }
    });
  </script>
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
  'referrer-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'set-cookie',
  'refresh',
]);

async function handleProxy(req, res, rawTargetUrl) {
  let targetUrl;
  let parsedUrl;
  try {
    targetUrl = normalizeUrl(rawTargetUrl);
    parsedUrl = await assertSafeUrl(targetUrl);
  } catch (err) {
    console.error(`[INVALID] ${req.method} ${rawTargetUrl} -> ${err.message}`);
    return res.status(400).send(`请求地址无效: ${err.message}`);
  }

  const upstreamHeaders = {};
  for (const [key, val] of Object.entries(req.headers)) {
    const lower = key.toLowerCase();
    if (SKIP_REQ_HEADERS.has(lower) || val === undefined) continue;
    if (lower === 'cookie') {
      const filtered = String(Array.isArray(val) ? val.join('; ') : val)
        .split(';')
        .map((s) => s.trim())
        .filter((s) => s && !s.startsWith('__proxy_last='))
        .join('; ');
      if (!filtered) continue;
      upstreamHeaders[key] = filtered;
      continue;
    }
    upstreamHeaders[key] = Array.isArray(val) ? val.join(', ') : val;
  }

  const method = req.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  if (hasBody || req.headers.origin) {
    upstreamHeaders['origin'] = parsedUrl.origin;
  }

  const realReferer = req.headers.referer
    ? extractProxyTargetFromUrl(req.headers.referer, req.headers.host)
    : '';
  upstreamHeaders['referer'] = realReferer || `${parsedUrl.origin}/`;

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

    const location = upstreamRes.headers.get('location');
    if (upstreamRes.status >= 300 && upstreamRes.status < 400 && location) {
      let nextTarget = location;
      try {
        nextTarget = new URL(location, targetUrl).toString();
      } catch {}
      console.log(`[REDIRECT ${upstreamRes.status}] ${targetUrl} -> ${nextTarget}`);
      res.status(upstreamRes.status);
      res.setHeader('Location', toProxyUrl(location, targetUrl));
      return res.end();
    }

    upstreamRes.headers.forEach((value, key) => {
      if (!SKIP_RES_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });

    const refreshHeader = upstreamRes.headers.get('refresh');
    if (refreshHeader) {
      const m = refreshHeader.match(/^(\s*\d+\s*;\s*url\s*=\s*)(.+)$/i);
      if (m) {
        const rawUrl = m[2].trim().replace(/^['"]|['"]$/g, '');
        res.setHeader('Refresh', `${m[1]}${toProxyUrl(rawUrl, targetUrl)}`);
      }
    }

    const rawCookies =
      typeof upstreamRes.headers.getSetCookie === 'function'
        ? upstreamRes.headers.getSetCookie()
        : upstreamRes.headers.get('set-cookie')
          ? [upstreamRes.headers.get('set-cookie')]
          : [];
    if (rawCookies.length) {
      const rewrittenCookies = rawCookies.map((c) => {
        let out = c
          .replace(/;\s*Domain=[^;]*/gi, '')
          .replace(/;\s*Secure\b/gi, '')
          .replace(/;\s*SameSite=None\b/gi, '; SameSite=Lax');
        if (/;\s*Path=/i.test(out)) {
          out = out.replace(/;\s*Path=[^;]*/gi, '; Path=/');
        } else {
          out += '; Path=/';
        }
        return out;
      });
      res.setHeader('Set-Cookie', rewrittenCookies);
    }

    const status = upstreamRes.status;
    const contentType = (upstreamRes.headers.get('content-type') || '').toLowerCase();
    console.log(`[PROXY ${status}] ${method} ${targetUrl}${contentType ? ` (${contentType.split(';')[0]})` : ''}`);

    if (method === 'HEAD' || status === 204 || status === 304) {
      return res.status(status).end();
    }

    const buffer = Buffer.from(await upstreamRes.arrayBuffer());

    res.status(status);
    if (contentType.includes('text/html')) {
      if (req.headers['sec-fetch-dest'] !== 'iframe') {
        res.cookie('__proxy_last', encodeTarget(targetUrl), {
          httpOnly: true,
          sameSite: 'lax',
          path: '/',
        });
      }
      const html = decodeText(buffer, contentType, true);
      const rewritten = rewriteHtml(html, targetUrl);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(rewritten);
    }
    if (contentType.includes('text/css')) {
      const css = decodeText(buffer, contentType, false);
      res.setHeader('Content-Type', 'text/css; charset=utf-8');
      return res.send(rewriteCss(css, targetUrl));
    }

    return res.send(buffer);
  } catch (err) {
    console.error(`[ERROR] ${method} ${targetUrl} -> ${err.message}`);
    return res.status(502).send(`代理请求失败 (${targetUrl}): ${err.message}`);
  }
}

app.all('/p/:encoded', async (req, res) => {
  const decodedUrl = decodeTarget(req.params.encoded);
  if (!decodedUrl) {
    console.log(`[INVALID /p] ${req.originalUrl}`);
    return res.status(400).send('无效的代理编码地址');
  }
  const mergedUrl = mergeIncomingQuery(decodedUrl, req.originalUrl);
  return handleProxy(req, res, mergedUrl);
});

app.all('/proxy', async (req, res) => {
  const raw =
    extractRawUrlParam(req.originalUrl) ||
    (typeof req.query.url === 'string' ? req.query.url : '');
  let targetUrl;
  try {
    targetUrl = normalizeUrl(raw);
    await assertSafeUrl(targetUrl);
  } catch (err) {
    return res.status(400).send(`请求地址无效: ${err.message}`);
  }
  if (req.method.toUpperCase() === 'GET') {
    return res.redirect(302, `${PROXY_PREFIX}${encodeTarget(targetUrl)}`);
  }
  return handleProxy(req, res, targetUrl);
});

app.use((req, res) => {
  if (req.path === '/' || req.path === '/favicon.ico' || req.path === CURSOR_ROUTE) {
    return res.status(404).send('Not Found');
  }

  let baseTarget = '';
  let relPath = req.originalUrl;

  if (req.originalUrl.startsWith(PROXY_PREFIX)) {
    const rest = req.originalUrl.slice(PROXY_PREFIX.length);
    const sepIdx = rest.search(/[/?#]/);
    if (sepIdx !== -1) {
      const decodedBase = decodeTarget(rest.slice(0, sepIdx));
      if (decodedBase) {
        baseTarget = decodedBase;
        relPath = rest.slice(sepIdx);
      }
    }
  }

  if (!baseTarget && req.headers.referer) {
    baseTarget = extractProxyTargetFromUrl(req.headers.referer, req.headers.host);
  }
  if (!baseTarget) {
    const lastCookie = getCookie(req, '__proxy_last');
    if (lastCookie) baseTarget = decodeTarget(lastCookie) || '';
  }

  if (!baseTarget) {
    console.log(`[FALLBACK 404] ${req.originalUrl} (no base)`);
    return res.status(404).send('未找到对应的代理地址，请返回首页重新输入网址打开。');
  }

  try {
    const resolved = new URL(relPath, baseTarget).toString();
    if (!/^https?:\/\//i.test(resolved)) {
      return res.status(400).send('不支持的协议');
    }
    console.log(`[FALLBACK 307] ${req.originalUrl} -> ${resolved}`);
    return res.redirect(307, `${PROXY_PREFIX}${encodeTarget(resolved)}`);
  } catch {
    return res.status(404).send('地址解析失败，请返回首页重新输入网址打开。');
  }
});

app.listen(PORT, () => {
  console.log(`网页代理已启动: http://localhost:${PORT}`);
  const cursorFile = findCursorFile();
  if (cursorFile) {
    console.log(`已加载自定义光标: ${path.basename(cursorFile)}`);
  } else {
    console.log('未找到光标图片，请把 images (18).jpeg 或 cursor.png 放到 server.js 同目录');
  }
});
