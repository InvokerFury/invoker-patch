// Loads the WebAssembly bundle. Kept as a file (not inline) so the
// Content-Security-Policy can forbid inline scripts.
import init from "/pkg/invoker_web.js";
init({ module_or_path: "/pkg/invoker_web_bg.wasm" });
