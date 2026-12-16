// OpenCode resolves a local plugin directory through ./server or ./index.
// Keep the implementation in dist/index.js and re-export it here so both
// `plugins: ["<dir>"]` and a package-style entry keep working.
export { default, parseClientFile, pinMatches, proxyUrl } from "./dist/index.js"
