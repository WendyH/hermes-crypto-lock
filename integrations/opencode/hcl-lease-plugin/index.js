// OpenCode resolves a local plugin directory through ./server or ./index.
// Keep the implementation in dist/index.js and expose it from the root as well
// so both `plugins: ["<dir>"]` and a future package-style entry keep working.
export { default } from "./dist/index.js"
