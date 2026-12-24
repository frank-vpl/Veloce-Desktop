/*
 * Vite configuration for the Tauri frontend.
 *
 * Relative base so the built assets load from the Tauri webview, a fixed
 * loopback dev port (Tauri expects it), and an ES2021/Safari 15 build
 * target matching the oldest supported webviews.
 */
import { defineConfig } from "vite";
export default defineConfig({
  base: "./",
  server: { port: 1420, strictPort: true, host: "127.0.0.1" },
  build: { target: ["es2021", "safari15"], assetsInlineLimit: 10000 },
});
