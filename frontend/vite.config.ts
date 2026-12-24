import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": process.env.API_URL ?? "http://127.0.0.1:8000" },
  },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [{ name: "charts", test: /node_modules[\\/](recharts|d3-|victory)/ }],
        },
      },
    },
  },
  test: { environment: "jsdom", setupFiles: "./src/test-setup.ts", css: false },
});
