/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#060d1f',
          900: '#0a1428',
          850: '#0e1b36',
          800: '#122242',
          700: '#1b3160',
          600: '#27437c',
        },
      },
    },
  },
  plugins: [],
};
