import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwind from '@tailwindcss/vite'
import { resolve } from 'node:path'

export default defineConfig({
  plugins: [vue(), tailwind()],
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  build: {
    outDir: resolve(import.meta.dirname, '../web'),
    emptyOutDir: false,
    lib: { entry: resolve(import.meta.dirname, 'src/main.ts'), name: 'AicDashboard', formats: ['iife'], fileName: () => 'dashboard.js', cssFileName: 'dashboard' },
    cssMinify: true,
    minify: true,
    sourcemap: false,
    target: 'es2020'
  }
})
