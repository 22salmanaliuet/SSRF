/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      colors: {
        background: "#090B10",
        card: "#11141D",
        inset: "#0A0D14",
        primary: "#3B82F6",
        critical: "#EF4444",
        high: "#F97316",
        medium: "#F59E0B",
        low: "#06B6D4",
        success: "#10B981",
        info: "#64748B",
      },
    },
  },
  plugins: [],
}
