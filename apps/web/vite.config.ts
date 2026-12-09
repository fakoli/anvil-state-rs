import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const ANVIL_DEV_API_TARGET = "http://127.0.0.1:8780";
const ANVIL_DEV_ORIGIN = "http://127.0.0.1:5173";

function createLoopbackProxy() {
  return {
    target: ANVIL_DEV_API_TARGET,
    changeOrigin: true,
    configure: (proxy: {
      on: (
        event: "proxyReq",
        listener: (proxyReq: {
          getHeader: (name: string) => unknown;
          setHeader: (name: string, value: string) => void;
        }) => void,
      ) => void;
    }) => {
      proxy.on("proxyReq", (proxyReq) => {
        if (proxyReq.getHeader("origin") === ANVIL_DEV_ORIGIN) {
          proxyReq.setHeader("origin", ANVIL_DEV_API_TARGET);
        }
      });
    },
  };
}

export default defineConfig({
  base: "/",
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    cors: false,
    proxy: {
      "/api": createLoopbackProxy(),
      "/hosts": createLoopbackProxy(),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/testSetup.ts"],
    exclude: ["node_modules/**", "dist/**", "e2e/**", "scripts/**"],
  },
});
