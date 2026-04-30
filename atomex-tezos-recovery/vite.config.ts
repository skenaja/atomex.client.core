import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Taquito and friends reach for Node-style globals (Buffer, process). Map them
// to browser-compatible polyfills at build time.
export default defineConfig({
  plugins: [react()],
  define: {
    "process.env": "{}",
    global: "globalThis",
  },
  resolve: {
    alias: {
      buffer: "buffer/",
    },
  },
  optimizeDeps: {
    include: ["buffer"],
  },
});
