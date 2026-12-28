#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The page applications.py opens in a browser, served inside the guest on loopback.

    web_page.py PORT LOG

The page keeps asking public sites which address they see, and gathers WebRTC
candidates from public STUN and TURN servers. It reports each answer back here,
and each becomes a line of JSON in LOG. No browser is driven from outside: a
driver would need its own profile settings, and these are the ones under test.
"""

from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#: Sites that let another page read their answer. The first also says which HTTP
#: version it was asked with; the second offers HTTP/3 in its headers.
PAGE = b"""<!doctype html><meta charset="utf-8"><title>TTP applications</title><script>
const SITES = ["https://www.cloudflare.com/cdn-cgi/trace", "https://icanhazip.com/"];
const ICE = [
  {urls: ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"]},
  // Refused for lack of an account: the attempt is what matters.
  {urls: ["turn:turn.cloudflare.com:3478?transport=tcp", "turns:turn.cloudflare.com:5349?transport=tcp"],
   username: "none", credential: "none"},
];
const sleep = ms => new Promise(done => setTimeout(done, ms));
const report = data => fetch("/report", {method: "POST", body: JSON.stringify(data)}).catch(() => 0);

async function ask(site) {
  try {
    const answer = await fetch(site + "?" + Math.random(), {cache: "no-store", signal: AbortSignal.timeout(15000)});
    const text = await answer.text();
    const field = name => (text.match(new RegExp("^" + name + "=(.*)$", "m")) || [])[1];
    await report({kind: "page", site, ok: answer.ok, address: field("ip") || text.trim(), http: field("http") || ""});
  } catch (error) { await report({kind: "page", site, ok: false, error: error.name}); }
}

async function gather() {
  const peer = new RTCPeerConnection({iceServers: ICE}), found = [];
  peer.onicecandidate = event => {
    const c = event.candidate;
    if (c && c.candidate) found.push({type: c.type, protocol: c.protocol, address: c.address});
  };
  peer.createDataChannel("ttp");
  await peer.setLocalDescription(await peer.createOffer());
  const deadline = Date.now() + 20000;
  while (peer.iceGatheringState !== "complete" && Date.now() < deadline) await sleep(200);
  await report({kind: "webrtc", state: peer.iceGatheringState, candidates: found});
  peer.close();
}

(async () => { for (;;) { await Promise.all(SITES.map(ask)); await sleep(500); } })();
(async () => { for (;;) {
  await gather().catch(error => report({kind: "webrtc", error: String(error)}));
  await sleep(2000);
} })();
</script>"""


class Handler(BaseHTTPRequestHandler):
    log = ""

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def do_POST(self) -> None:
        line = self.rfile.read(int(self.headers["Content-Length"]))
        with open(self.log, "ab") as stream:
            stream.write(line + b"\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass


if __name__ == "__main__":
    Handler.log = sys.argv[2]
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
