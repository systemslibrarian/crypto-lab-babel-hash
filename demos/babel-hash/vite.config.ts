import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-babel-hash/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'babel-hash-python-kit.zip', prefix: 'babel-hash-python-kit' }),
  ],
  build: {
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  },
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts']
  }
});
