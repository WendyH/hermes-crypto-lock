// OpenCode V2 plugin: loopback relay for the HCL proxy.
//
// Why a relay instead of the V1 `chat.headers` hook?
//   OpenCode 2.4.3 removed `chat.headers`. Its V2 plugin API offers
//   `aisdk.hook("language", ...)`, but a custom `providers.<id>` entry is
//   resolved by the native provider path in 2.4.3 and never reaches that hook
//   (verified against the installed binary). A local loopback relay is the
//   adapter that can add a fresh lease to every HTTP request for both the CLI
//   and Desktop, which share this config and the bundled CLI.
//
// Security properties:
//   * The relay listens on 127.0.0.1 only.
//   * It asks the local HCL broker for a short-lived hcl_lease_ token on every
//     request and never caches it, so a revoked lease fails immediately and a
//     newly approved session works on the next request without a restart.
//   * It removes the incoming Authorization header, so the placeholder
//     `apiKey: "hcl"` never reaches the server and the real provider key never
//     enters any local config, env var or log.
//   * The HCL server's SPKI pin from `client.toml` is verified on every TLS
//     connection, matching the `hcl` client's own rule.
//   * No token value is logged or returned to the client.

import http from "node:http"
import https from "node:https"
import { execFile } from "node:child_process"
import { createHash, randomUUID } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { promisify } from "node:util"

const run = promisify(execFile)

const WIN = process.platform === "win32"
// `hcl install --install-self` puts both the binary and the config under
// %LOCALAPPDATA%\HCL on Windows and ~/.config/hcl with ~/.local/bin/hcl on
// Linux. Deriving the defaults from one root keeps them consistent.
const DEFAULT_DIR = WIN
  ? join(process.env.LOCALAPPDATA || join(homedir(), "AppData", "Local"), "HCL")
  : join(homedir(), ".config", "hcl")
const DEFAULT_CLIENT = WIN
  ? join(DEFAULT_DIR, "bin", "hcl.exe")
  : join(homedir(), ".local", "bin", "hcl")
const DEFAULT_CONFIG = join(DEFAULT_DIR, "client.toml")

const CLIENT = process.env.HCL_CLIENT || process.env.HCL_VAULT_CLIENT || DEFAULT_CLIENT
const CONFIG = process.env.HCL_CONFIG || process.env.HCL_VAULT_CONFIG || DEFAULT_CONFIG
const PORT = Number(process.env.HCL_RELAY_PORT || 38999)
const HOST = "127.0.0.1"

// The v2 `client.toml` already carries the server URL, the SPKI pin and the
// default provider, so the relay does not need a second copy in the
// environment. Environment variables still win for testing and unusual setups.
const FILE = readClientFile(CONFIG)
const ORIGIN = (process.env.HCL_SERVER_URL || FILE.server || "").replace(/\/+$/, "")
const ROUTE = process.env.HCL_PROVIDER || process.env.HCL_VAULT_ROUTE || FILE.provider || "opencode"
const PIN = process.env.HCL_PIN || FILE.pin || ""
const CA_FILE = process.env.HCL_CA_FILE || join(dirname(CONFIG), "ca.pem")

// Stable session affinity for the OpenCode Go gateway.
//
// Generate the value exactly once per relay process and reuse it for every
// request and retry: a fresh randomUUID() per request would make the gateway
// route each call (and each streamed retry) on a different key, defeating its
// cache and split routing. When OpenCode sends its own x-opencode-session, it
// wins (preserved below); HCL_OPENCODE_SESSION pins a value across restarts.
const SESSION = process.env.HCL_OPENCODE_SESSION || randomUUID()

let cachedCa

function debug(...args) {
  if (process.env.HCL_LEASE_DEBUG === "1") {
    // Metadata only: never log the lease value.
    console.error("[hcl-lease]", ...args)
  }
}

/// Minimal reader for the flat `client.toml` written by `hcl join/install`.
///
/// The file is not user-authored TOML: the CLI writes `key = "value"` lines.
/// Parsing those three keys avoids shipping a TOML dependency and avoids
/// asking the operator to duplicate the URL and pin in the environment.
export function parseClientFile(text) {
  const field = (name) => {
    const match = text.match(new RegExp(`^\\s*${name}\\s*=\\s*"([^"]*)"`, "m"))
    return match ? match[1] : undefined
  }
  return {
    server: field("server"),
    pin: field("pin"),
    provider: field("provider"),
  }
}

function readClientFile(path) {
  try {
    return parseClientFile(readFileSync(path, "utf8"))
  } catch {
    return {}
  }
}

function caCertificate() {
  if (!existsSync(CA_FILE)) return undefined
  if (cachedCa === undefined) cachedCa = readFileSync(CA_FILE)
  return cachedCa
}

/// SHA-256 of the DER SubjectPublicKeyInfo, base64url without padding: the
/// same value `hcl` calls the SPKI pin and `hcl server tls show` prints.
export function pinMatches(certificate, pin) {
  if (!pin) return true
  const spki = certificate.publicKey.export({ type: "spki", format: "der" })
  return createHash("sha256").update(spki).digest("base64url") === pin
}

function checkServerIdentity(_servername, certificate) {
  if (pinMatches(certificate, PIN)) return undefined
  return new Error("HCL server certificate does not match the pin in client.toml")
}

function leaseProblem(error) {
  const code = error && typeof error === "object" ? Number(error.code) : NaN
  if (error && typeof error === "object" && error.killed) {
    return {
      status: 503,
      message: "hcl token did not answer in time; check that the HCL lease broker is running.",
    }
  }
  if (code === 5 || code === 6 || code === 7 || code === 9) {
    return {
      status: 503,
      message:
        `HCL lease is unavailable (hcl token exit ${code}: the session is not approved, was denied, timed out or was revoked). ` +
        "Approve the new session in Telegram, then retry. OpenCode does not need a restart.",
    }
  }
  if (code === 4) {
    return {
      status: 503,
      message: "HCL broker is not reachable; start it with `hcl broker` and retry.",
    }
  }
  if (code === 8) {
    return {
      status: 500,
      message: "HCL TLS pin mismatch; check `pin` in client.toml and the server certificate.",
    }
  }
  return {
    status: 502,
    message: `hcl token failed (exit ${Number.isNaN(code) ? "unknown" : code}); check that the HCL lease broker is running.`,
  }
}

async function readLease() {
  let stdout
  try {
    const result = await run(
      CLIENT,
      ["--config", CONFIG, "token", "--provider", ROUTE],
      {
        encoding: "utf8",
        maxBuffer: 1024 * 1024,
        timeout: 15000,
        windowsHide: true,
      },
    )
    stdout = result.stdout
  } catch (error) {
    // Never include child stdout/stderr in the error: it is not needed to
    // diagnose the failure and must not be copied into logs.
    throw Object.assign(new Error("lease request failed"), leaseProblem(error))
  }

  let parsed
  try {
    parsed = JSON.parse(stdout)
  } catch {
    throw Object.assign(new Error("invalid lease JSON"), {
      status: 502,
      message: "hcl token returned invalid JSON; refusing to send the request.",
    })
  }

  const token = parsed && parsed.access_token
  if (typeof token !== "string" || !token.startsWith("hcl_lease_") || token.length !== 53) {
    throw Object.assign(new Error("invalid lease token"), {
      status: 502,
      message: "hcl token returned no valid lease token; refusing to send the request.",
    })
  }
  return token
}

function sendError(res, status, message) {
  if (res.headersSent) {
    res.destroy()
    return
  }
  const body = JSON.stringify({
    error: {
      type: "hcl_lease_unavailable",
      message,
    },
  })
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  })
  res.end(body)
}

/// The HCL proxy path for an OpenCode request path (`/v1/chat/completions`).
export function proxyUrl(origin, route, path) {
  const suffix = path && path.startsWith("/") ? path : `/${path || ""}`
  return `${origin}/proxy/${route}${suffix}`
}

async function handle(req, res) {
  // Unauthenticated liveness marker for the smoke script. It does not ask the
  // broker for a lease, so probing it cannot start an approval cycle.
  if (req.method === "GET" && req.url === "/__hcl/relay") {
    const body = JSON.stringify({ ok: true, service: "hcl-lease-relay", port: PORT })
    res.writeHead(200, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
      "cache-control": "no-store",
    })
    res.end(body)
    return
  }

  let token
  try {
    token = await readLease()
  } catch (error) {
    const status = error && error.status ? error.status : 503
    const message = error && error.message && error.status
      ? error.message
      : "HCL lease request failed; check that the HCL lease broker is running."
    debug("relay lease failure:", status)
    sendError(res, status, message)
    return
  }

  const headers = { ...(req.headers || {}) }
  // The provider's placeholder key must not be mistaken for a lease by HCL.
  delete headers.authorization
  delete headers.host
  delete headers.connection
  delete headers["proxy-connection"]
  delete headers["content-length"]
  headers["x-hcl-lease-token"] = token
  if (!headers["x-opencode-session"]) {
    headers["x-opencode-session"] = SESSION
    // Metadata only; the session id is not a secret.
    debug("added x-opencode-session:", SESSION)
  }

  const url = proxyUrl(ORIGIN, ROUTE, req.url)

  const upstream = https.request(
    url,
    {
      method: req.method || "POST",
      headers,
      ca: caCertificate(),
      rejectUnauthorized: true,
      checkServerIdentity: PIN ? checkServerIdentity : undefined,
    },
    (upstreamRes) => {
      if (!res.headersSent) {
        res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers)
      }
      upstreamRes.pipe(res)
    },
  )

  upstream.on("error", (error) => {
    debug("relay upstream error:", error && error.code ? error.code : "unknown")
    if (!res.headersSent) {
      sendError(res, 502, "HCL relay could not reach the HCL server.")
    } else {
      res.destroy()
    }
  })

  req.on("aborted", () => upstream.destroy())
  req.pipe(upstream)
}

function startRelay() {
  const server = http.createServer((req, res) => {
    if (!ORIGIN) {
      sendError(res, 500, "HCL server URL is not set; install the client or export HCL_SERVER_URL.")
      return
    }
    handle(req, res).catch(() => sendError(res, 500, "HCL relay internal error."))
  })

  let retryTimer
  let listening = false
  let resolveReady
  const ready = new Promise((resolve) => {
    resolveReady = resolve
  })

  const listen = () => {
    if (listening) return
    server.listen(PORT, HOST, () => {
      listening = true
      if (retryTimer) {
        clearInterval(retryTimer)
        retryTimer = undefined
      }
      debug(`relay listening on http://${HOST}:${PORT}`)
      resolveReady()
    })
  }

  server.on("error", (error) => {
    if (error && error.code === "EADDRINUSE") {
      // Another OpenCode server (Desktop/CLI) already owns the loopback relay.
      // It is stateless, so reuse it. Keep retrying in case that process exits.
      debug(`relay port ${PORT} is already in use; reusing the existing relay`)
      resolveReady()
      if (!retryTimer) {
        retryTimer = setInterval(() => {
          listen()
        }, 5000)
        retryTimer.unref?.()
      }
      return
    }
    debug("relay listen error:", error && error.code ? error.code : "unknown")
    resolveReady()
  })

  listen()

  return {
    ready,
    dispose() {
      if (retryTimer) clearInterval(retryTimer)
      if (listening) {
        try {
          server.close()
        } catch {
          // ignore shutdown errors
        }
      }
      listening = false
    },
  }
}

export default {
  id: "hcl-lease",
  async setup() {
    const relay = startRelay()
    await relay.ready
    return () => relay.dispose()
  },
}
