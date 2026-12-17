/** @type {import('tailwindcss').Config} */
// Bundled Tailwind (v3, same major as the former Play CDN script) so the
// console is fully styled offline / air-gapped. Theme values are copied
// verbatim from the old inline `tailwind.config` in index.html to keep
// visual parity with the CDN build.
export default {
  darkMode: 'class',
  content: [
    './index.html',
    './App.tsx',
    './index.tsx',
    './components/**/*.{ts,tsx}',
    './services/**/*.{ts,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        brand: {
          50: '#eef2ff',
          100: '#e0e7ff',
          500: '#6366f1',
          600: '#4f46e5',
          700: '#4338ca',
          900: '#312e81',
        },
      },
    },
  },
  plugins: [],
};
