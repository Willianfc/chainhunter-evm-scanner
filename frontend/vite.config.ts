import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Proxy /api -> backend em dev; em prod o nginx faz o mesmo roteamento.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true,
      },
    },
  },
});
