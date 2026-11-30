// A stand-in for api.anthropic.com over HTTP/2 (and HTTP/1.1, by ALPN), for test/intercept-e2e.sh:
// every request gets 200 JSON naming the protocol it arrived on and the body's length.
// Usage: node h2-upstream.js <cert> <key> <port-file>
"use strict";
const fs = require("fs");
const http2 = require("http2");
const [cert, key, portFile] = process.argv.slice(2);
const srv = http2.createSecureServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key), allowHTTP1: true,
  minVersion: "TLSv1.3" }, (req, res) => {
  let n = 0;
  req.on("data", (c) => { n += c.length; });
  req.on("end", () => {
    const b = JSON.stringify({ protocol: req.httpVersion, got_bytes: n, model: "claude-test",
      usage: { input_tokens: 2, output_tokens: 3 } });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(b);
  });
});
srv.listen(0, "127.0.0.1", () => fs.writeFileSync(portFile, String(srv.address().port)));
