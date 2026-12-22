/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        intel: {
          bg: "#080d1a",
          surface: "#0f172a",
          panel: "#162036",
          border: "#1e2d4a",
          accent: "#2563eb",
          glow: "#38bdf8",
        },
      },
    },
  },
  plugins: [],
};
