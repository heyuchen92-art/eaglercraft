const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
const PORT = 3000;

// 将此处替换为你想要代理的目标站点（确保你有权限访问）
const TARGET_URL = 'https://eaglercraft.com';

app.use(
  '/proxy',
  createProxyMiddleware({
    target: TARGET_URL,
    changeOrigin: true, // 修改请求头中的 Host，避免目标站拒绝
    ws: true,           // 支持 WebSocket 转发
    pathRewrite: {
      '^/proxy': '',    // 去掉 URL 前缀再发给目标站
    },
    onProxyRes(proxyRes) {
      // 如果需要在 iframe 中内嵌展示，移除相关限制响应头
      delete proxyRes.headers['x-frame-options'];
      delete proxyRes.headers['content-security-policy'];
    },
    onError(err, req, res) {
      console.error('代理请求出错:', err.message);
      if (!res.headersSent) {
        res.status(502).send('代理服务器连接目标站点失败');
      }
    },
  })
);

app.get('/', (req, res) => {
  res.send('代理服务运行中，请访问 <a href="/proxy">/proxy</a>');
});

app.listen(PORT, () => {
  console.log(`代理服务已启动：http://localhost:${PORT}/proxy`);
});
