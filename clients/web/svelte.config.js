import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  preprocess: vitePreprocess(),
  kit: {
    // Build 100% statique, auto-hébergeable (ex. onion service, voir deploy/tor/).
    adapter: adapter({ fallback: 'index.html' })
  }
};

export default config;
