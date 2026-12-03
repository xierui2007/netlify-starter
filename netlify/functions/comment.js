const RAW_HANDLER = process.env._HANDLER;
process.env._HANDLER = 'comment.handler';
process.env.NODE_ENV = 'netlify';          // ← 本次新增，必须在 require 之前

const http = require('http');
const Waline = require('@waline/vercel');
const serverless = require('serverless-http');

const PREFIX = '/.netlify/functions/comment';

const app = Waline({ env: 'netlify' });
const inner = serverless(http.createServer(app));

exports.handler = async (event, context) => {
  const qs = event.queryStringParameters || {};
  if (qs.__diag === '1') {
    return {
      statusCode: 200,
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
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

  let p = event.path || '/';
  if (p.startsWith('/.netlify/functions/')) {
    p = PREFIX + p.replace(/^\/\.netlify\/functions\/[^/]+/, '');
  } else if (p !== PREFIX) {
    p = PREFIX + (p === '/' ? '' : p);
  }
  event.path = p || PREFIX;

  return inner(event, context);
};
