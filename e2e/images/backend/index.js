const express = require("express");
const http2 = require("http2");
const http2Express = require("http2-express");
const fs = require("fs");

const app = http2Express(express);
require("express-ws")(app);

app.enable("trust proxy");

const backendName = process.env.BACKEND_NAME || "backend";
let unstableFailuresRemaining = Number.parseInt(
  process.env.UNSTABLE_FAILS || "0",
  10,
);

app.get("/version", (req, res, _next) => {
  res.send(req.httpVersion);
});

app.get("/", (_req, res, _next) => {
  res.send("Hello, World!");
});

app.get("/whoami", (_req, res, _next) => {
  res.send(backendName);
});

app.all("/unstable", (req, res, _next) => {
  const sleep = Number.parseInt(req.query.sleep || "0", 10);
  const unsafe = req.query.unsafe === "true";
  if (sleep > 0) {
    setTimeout(() => {
      res.send(backendName);
    }, sleep);
    return;
  }

  if (unstableFailuresRemaining > 0) {
    unstableFailuresRemaining -= 1;
    if (unsafe) {
      req.socket.destroy();
    } else {
      res.status(503).send(`unstable:${backendName}`);
    }
    return;
  }

  res.send(backendName);
});

app.get("/ip", (req, res, _next) => {
  res.send(req.ip);
});

app.get("/hostname", (req, res, _next) => {
  res.send(req.headers.host);
});

app.get("/header", (req, res, _next) => {
  res.send(req.headers["x-some-header"]);
});

app.all("/unsafe", (req, _res, _next) => {
  req.socket.destroy();
});

app.get("/tls", (req, res, _next) => {
  if (req.socket.encrypted) {
    res.send("Hello, World!");
  } else {
    res.status(403).send("Not TLS");
  }
});

const cacheVersions = {};

app.get("/cache-etag", (req, res) => {
  const id = req.query.id || "default";
  const version = cacheVersions[id] || 1;
  const etag = `W/"v${version}"`;
  const lastModified = new Date(Date.UTC(2024, 0, version)).toUTCString();

  if (req.headers["if-none-match"] === etag) {
    return res
      .status(304)
      .set("ETag", etag)
      .set("Date", new Date().toUTCString())
      .end();
  }

  res
    .status(200)
    .set("ETag", etag)
    .set("Last-Modified", lastModified)
    .set("Cache-Control", "public, max-age=300")
    .send(`v${version}`);
});

app.post("/cache-etag/update", express.json(), (req, res) => {
  const id = req.query.id || "default";
  cacheVersions[id] = (cacheVersions[id] || 1) + 1;
  const newVersion = cacheVersions[id];
  res.send(`updated to v${newVersion}`);
});

const swrVersions = {};
const swrFetchCounts = {};
const swrSlowMode = {};

app.get("/cache-swr", (req, res) => {
  const id = req.query.id || "default";
  const version = swrVersions[id] || 1;
  const fetchCount = (swrFetchCounts[id] || 0) + 1;
  swrFetchCounts[id] = fetchCount;

  const send = () => {
    res
      .status(200)
      .set("Cache-Control", "public, max-age=1, stale-while-revalidate=60")
      .set("X-Backend-Version", String(version))
      .set("X-Backend-Fetch-Count", String(fetchCount))
      .send(`swr-v${version}`);
  };

  // One-shot delay so a revalidating leader stays in flight long enough for a
  // concurrent follower to observe the stale entry.
  if (swrSlowMode[id]) {
    swrSlowMode[id] = false;
    setTimeout(send, 1500);
    return;
  }

  send();
});

app.post("/cache-swr/update", express.json(), (req, res) => {
  const id = req.query.id || "default";
  swrVersions[id] = (swrVersions[id] || 1) + 1;
  swrFetchCounts[id] = 0;
  res.send(`swr updated to v${swrVersions[id]}`);
});

app.post("/cache-swr/slow", express.json(), (req, res) => {
  const id = req.query.id || "default";
  swrSlowMode[id] = true;
  res.send(`swr slow mode enabled for ${id}`);
});

const sieErrorMode = {};
const sieVersions = {};

app.get("/cache-sie", (req, res) => {
  const id = req.query.id || "default";
  const version = sieVersions[id] || 1;

  if (sieErrorMode[id]) {
    return res.status(503).send(`sie-error:${id}`);
  }

  res
    .status(200)
    .set("Cache-Control", "public, max-age=300, stale-if-error=60")
    .set("X-Backend-Version", String(version))
    .send(`sie-v${version}`);
});

app.post("/cache-sie/error", express.json(), (req, res) => {
  const id = req.query.id || "default";
  sieErrorMode[id] = true;
  res.send(`sie error mode enabled for ${id}`);
});

app.post("/cache-sie/recover", express.json(), (req, res) => {
  const id = req.query.id || "default";
  sieErrorMode[id] = false;
  res.send(`sie error mode disabled for ${id}`);
});

app.post("/cache-sie/update", express.json(), (req, res) => {
  const id = req.query.id || "default";
  sieVersions[id] = (sieVersions[id] || 1) + 1;
  sieErrorMode[id] = false;
  res.send(`sie updated to v${sieVersions[id]}`);
});

app.post("/echo-body", express.text({ type: "*/*" }), (req, res, _next) => {
  res.send(req.body || "");
});

app.put("/echo-body", express.text({ type: "*/*" }), (req, res, _next) => {
  res.send(req.body || "");
});

app.all("/method", (req, res, _next) => {
  res.send(req.method);
});

app.get("/status", (req, res, _next) => {
  const code = Number.parseInt(req.query.code || "200", 10);
  res.status(code).send(`status:${code}`);
});

app.get("/redirect", (req, res, _next) => {
  const target = req.query.target || "/";
  const code = Number.parseInt(req.query.code || "302", 10);
  res.redirect(code, target);
});

app.get("/echo-header", (req, res, _next) => {
  const name = req.query.name || "";
  const value = req.headers[name.toLowerCase()] || "";
  res.send(value);
});

// Like /echo-header, but answers `Range: bytes=<start>-<end>` with a 206 for
// that slice of the value.
app.get("/echo-header-range", (req, res, _next) => {
  const name = req.query.name || "";
  const value = Buffer.from(req.headers[name.toLowerCase()] || "");
  const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range || "");
  res.type("text/html");
  if (!range) {
    res.send(value);
    return;
  }
  const start = Number(range[1]);
  const end = Math.min(Number(range[2]), value.length - 1);
  res
    .status(206)
    .set("Content-Range", `bytes ${start}-${end}/${value.length}`)
    .send(value.subarray(start, end + 1));
});

// Like /echo-header, but sets `Cache-Control` from the `cache_control` query
// parameter.
app.get("/echo-header-cache-control", (req, res, _next) => {
  const name = req.query.name || "";
  res.type("text/html");
  if (req.query.cache_control) {
    res.set("Cache-Control", req.query.cache_control);
  }
  res.send(Buffer.from(req.headers[name.toLowerCase()] || ""));
});

const activeHolds = {};
app.get("/hold", (req, res, _next) => {
  const id = req.query.id || "default";
  activeHolds[id] = (activeHolds[id] || 0) + 1;
  res.set("X-Active-Holds", String(activeHolds[id]));

  const timeout = setTimeout(() => {
    delete activeHolds[id];
    res.send(`released:${id}`);
  }, 10000);
  req.on("close", () => {
    clearTimeout(timeout);
    activeHolds[id] = Math.max(0, (activeHolds[id] || 1) - 1);
  });
});

const purgeCache = {};
app.get("/cache-purge", (req, res, _next) => {
  const id = req.query.id || "default";
  const version = purgeCache[id] || 1;
  res
    .status(200)
    .set("Cache-Control", "public, max-age=300")
    .send(`purge-v${version}`);
});

app.post("/cache-purge/update", express.json(), (req, res, _next) => {
  const id = req.query.id || "default";
  purgeCache[id] = (purgeCache[id] || 1) + 1;
  res.send(`purge updated to v${purgeCache[id]}`);
});

app.get("/cache-set-cookie", (_req, res, _next) => {
  res
    .status(200)
    .set("Cache-Control", "public, max-age=300")
    .set("Set-Cookie", "session=abc123; Path=/")
    .send("set-cookie-response");
});

// Mimics the headers of an RFC 9842 origin. It does not compress anything:
// with an `Available-Dictionary` request header it labels the response `dcz`
// and sends the dcz magic bytes followed by the offered
// `Available-Dictionary` value as ASCII, so a test can
// tell which request produced a cached response. The body is not a valid
// dcz stream. Without the header it sends an uncompressed body.
const DCZ_MAGIC = Buffer.from([0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00]);

app.get("/dictionary-compressed", (req, res, _next) => {
  const offered = req.headers["available-dictionary"];
  res
    .status(200)
    .set("Cache-Control", "public, max-age=300")
    .set("Content-Type", "application/javascript")
    .set("Vary", "Accept-Encoding, Available-Dictionary");
  if (offered) {
    res
      .set("Content-Encoding", "dcz")
      .send(Buffer.concat([DCZ_MAGIC, Buffer.from(offered)]));
    return;
  }
  res.send("full-response");
});

app.ws("/echo", (ws, _req) => {
  ws.on("message", (msg) => {
    ws.send(msg);
  });
});

try {
  // NOTE: No WebSocket support when using `https.createServer({...}, app).listen(<port>)`...
  // This isn't a problem, as TLS backend tests are just basic reverse proxying tests for now...
  http2
    .createSecureServer(
      {
        key: fs.readFileSync("/etc/certs/server.key"),
        cert: fs.readFileSync("/etc/certs/server.crt"),
        allowHTTP1: true,
      },
      app,
    )
    .listen(3001);
} catch (error) {
  // Probably the certificate didn't load, but this could be still useful for plaintext
  // HTTP server...
  console.error("Failed to start HTTPS server:", error);
}

app.listen(3000);
