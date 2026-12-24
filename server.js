
const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
const PORT = process.env.PORT || 3000;

// 替换为你实际要代理的目标站点
const TARGET_URL = 'https://eaglercraft.com';

app.use(
  '/',
  createProxyMiddleware({
    target: TARGET_URL,
    changeOrigin: true,
    ws: true,
    onProxyRes(proxyRes) {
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

app.listen(PORT, () => {
  console.log(`代理服务已启动，端口：${PORT}`);
});
