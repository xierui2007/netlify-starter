// netlify/functions/comment.js
// 两个关键点，都必须在 require 之前：
// 1) NODE_ENV 设成 netlify —— Waline 靠 think.env 判断运行环境，
//    否则 /ui 后台不会挂到函数前缀下，请求超时中间件还会崩在 Netlify 的 mock response 上。
// 2) _HANDLER 固定成 comment.handler —— Waline 靠它推导 /.netlify/functions/<函数名> 前缀。

const RAW_HANDLER = process.env._HANDLER;
process.env._HANDLER = 'comment.handler';
process.env.NODE_ENV = 'netlify';

const http = require('http');
const Waline = require('@waline/vercel');
const serverless = require('serverless-http');

const PREFIX = '/.netlify/functions/comment';

const app = Waline({ env: 'netlify' });
const inner = serverless(http.createServer(app));

exports.handler = async (event, context) => {
  const qs = event.queryStringParameters || {};

  // 诊断：GET /.netlify/functions/comment?__diag=1
  if (qs.__diag === '1') {
    return {
      statusCode: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      },
      body: JSON.stringify({
        rawHandler: RAW_HANDLER || null,
        handlerNow: process.env._HANDLER,
        nodeEnv: process.env.NODE_ENV,
        prefixUsed: `/.netlify/functions/${(process.env._HANDLER || '').replace(/\.handler$/, '')}`,
        eventPath: event.path,
        rawUrl: event.rawUrl,
      }),
    };
  }

  // 路径统一成 Waline 期望的绝对形式：/.netlify/functions/comment/xxx
  let p = event.path || '/';
  if (p.startsWith('/.netlify/functions/')) {
    p = PREFIX + p.replace(/^\/\.netlify\/functions\/[^/]+/, '');
  } else if (p !== PREFIX) {
    p = PREFIX + (p === '/' ? '' : p);
  }
  event.path = p || PREFIX;

  return inner(event, context);
};
