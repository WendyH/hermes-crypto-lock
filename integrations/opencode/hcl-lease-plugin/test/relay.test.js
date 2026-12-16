// Unit tests for the parts of the relay that do not need OpenCode, a broker or
// a network: the flat client.toml reader, the SPKI pin check and URL building.

import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import test from "node:test"

import { parseClientFile, pinMatches, proxyUrl } from "../index.js"

test("reads the keys written by hcl join", () => {
  const parsed = parseClientFile(
    [
      'server = "https://vault.example.com:9443"',
      'token = "secret"',
      'pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"',
      'client_id = "laptop-01"',
      'provider = "opencode-go"',
    ].join("\n"),
  )
  assert.equal(parsed.server, "https://vault.example.com:9443")
  assert.equal(parsed.pin, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
  assert.equal(parsed.provider, "opencode-go")
})

test("ignores comments and missing keys", () => {
  const parsed = parseClientFile('# server = "https://ignored"\nserver = "https://real"\n')
  assert.equal(parsed.server, "https://real")
  assert.equal(parsed.pin, undefined)
  assert.equal(parsed.provider, undefined)
})

test("pinMatches compares the base64url SHA-256 of the DER SPKI", () => {
  const spki = Buffer.from([1, 2, 3, 4, 5])
  const cert = { publicKey: { export: () => spki } }
  const pin = createHash("sha256").update(spki).digest("base64url")
  assert.equal(pinMatches(cert, pin), true)
  assert.equal(pinMatches(cert, "another-pin"), false)
  assert.equal(pinMatches(cert, ""), true, "no pin means platform roots only")
})

test("proxyUrl keeps the request path and query", () => {
  assert.equal(
    proxyUrl("https://vault.example.com:9443", "opencode", "/v1/chat/completions?trace=1"),
    "https://vault.example.com:9443/proxy/opencode/v1/chat/completions?trace=1",
  )
  assert.equal(
    proxyUrl("https://vault.example.com:9443", "opencode", "v1/models"),
    "https://vault.example.com:9443/proxy/opencode/v1/models",
  )
})
