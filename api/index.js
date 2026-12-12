import { createServer } from "node:http";
import net from "node:net";
import { URL } from "node:url";
import { WebSocketServer, createWebSocketStream } from "ws";

const UUID = process.env.UUID || "10889da6-14ea-4cc8-97fa-6c0bc410f121";
const DOMAIN = process.env.DOMAIN || "example.com";
const REMARKS = process.env.REMARKS || "vercel-ws";
const WS_PATH = process.env.WS_PATH || "/";

// proxyIP：CF 系站点在边缘平台上直连会回环失败，需要经第三方中转
// 不配置时行为和原版一致（全部直连）
const PROXY_IP = process.env.PROXY_IP || "";
const PROXY_PORT = Number(process.env.PROXY_PORT || 443);

const uuidBytes = Buffer.from(UUID.replace(/-/g, ""), "hex");

// 这些域名直连必然连回自己，必须走 proxyIP
const CF_DOMAINS = [
  "cloudflare.com",
  "cloudflareclient.com",
  "workers.dev",
  "pages.dev",
  "chatgpt.com",
  "openai.com",
  "claude.ai",
  "anthropic.com",
  "discord.com",
  "discord.gg",
  "x.com",
  "twitter.com",
  "x.ai",
  "grok.com",
  "perplexity.ai",
  "copilot.microsoft.com",
];

function needsProxy(host) {
  if (!PROXY_IP) return false;
  const h = String(host).toLowerCase();
  return CF_DOMAINS.some((d) => h === d || h.endsWith("." + d));
}

/**
 * VLESS handshake parser
 * @see https://xtls.github.io/development/protocols/vless.html
 */
function parseHandshake(buf) {
  let offset = 0;
  const version = buf.readUInt8(offset);
  offset += 1;

  const id = buf.subarray(offset, offset + 16);
  offset += 16;

  const optLen = buf.readUInt8(offset);
  offset += 1 + optLen;

  const command = buf.readUInt8(offset);
  offset += 1;

  const port = buf.readUInt16BE(offset);
  offset += 2;

  const addressType = buf.readUInt8(offset);
  offset += 1;

  let host;
  if (addressType === 1) {
    host = Array.from(buf.subarray(offset, offset + 4)).join(".");
    offset += 4;
  } else if (addressType === 2) {
    const len = buf.readUInt8(offset++);
    host = buf.subarray(offset, offset + len).toString();
    offset += len;
  } else if (addressType === 3) {
    const segments = [];
    for (let i = 0; i < 8; i++) {
      segments.push(buf.readUInt16BE(offset).toString(16));
      offset += 2;
    }
    host = segments.join(":");
  } else {
    throw new Error(`Unsupported address type: ${addressType}`);
  }

  return { version, id, command, host, port, offset };
}

function vlessUrl() {
  const path = encodeURIComponent(WS_PATH);
  return `vless://${UUID}@${DOMAIN}:443?encryption=none&security=tls&sni=${DOMAIN}&fp=chrome&type=ws&host=${DOMAIN}&path=${path}#${REMARKS}`;
}

function subscriptionBase64() {
  return Buffer.from(`${vlessUrl()}\n`, "utf-8").toString("base64");
}

const server = createServer((req, res) => {
  const parsedUrl = new URL(req.url, "http://localhost");

  if (parsedUrl.pathname === "/") {
    const welcomeInfo = `
      <h3>Welcome</h3>
      <p>You can visit <span style="font-weight: bold">/your-uuid</span> to view your subscription information, enjoy it ~</p>
      <p>proxyIP: <span style="font-weight: bold">${PROXY_IP || "not configured"}</span></p>
      <h3>GitHub</h3>
      <a href="https://github.com/vevc/verlay" target="_blank" style="color: blue">https://github.com/vevc/verlay</a>
    `;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(welcomeInfo);
    return;
  }

  if (parsedUrl.pathname === `/${UUID}`) {
    res.writeHead(200, {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(subscriptionBase64());
    return;
  }

  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("Not Found");
});

const wss = new WebSocketServer({ server, path: WS_PATH });

wss.on("connection", (ws) => {
  ws.once("message", (msg) => {
    try {
      const buffer = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);
      const { version, id, host, port, offset } = parseHandshake(buffer);

      if (!id.equals(uuidBytes)) {
        ws.close();
        return;
      }

      ws.send(Buffer.from([version, 0]));

      const duplex = createWebSocketStream(ws);

      // CF 系站点走 proxyIP，其余直连
      const viaProxy = needsProxy(host);
      const targetHost = viaProxy ? PROXY_IP : host;
      const targetPort = viaProxy ? PROXY_PORT : port;

      const socket = net.connect({ host: targetHost, port: targetPort }, () => {
        socket.write(buffer.subarray(offset));
        duplex.pipe(socket).pipe(duplex);
      });

      duplex.on("error", () => {});
      socket.on("error", () => {
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      });
      socket.on("close", () => {
        try {
          ws.terminate();
        } catch {
          /* ignore */
        }
      });
      duplex.on("close", () => {
        try {
          socket.destroy();
        } catch {
          /* ignore */
        }
      });
    } catch {
      ws.close();
    }
  });
});

export default server;
