import { writable } from 'svelte/store';
import type { Mode, Theme } from './themes';

// Petit store persistant (localStorage), sûr en SPA.
function persisted<T extends string>(key: string, initial: T) {
  const saved = typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null;
  const store = writable<T>((saved as T) ?? initial);
  store.subscribe((value) => {
    if (typeof localStorage !== 'undefined') localStorage.setItem(key, value);
  });
  return store;
}

export const theme = persisted<Theme>('dring-theme', 'dring');
export const mode = persisted<Mode>('dring-mode', 'system');

/** Applique le mode au document : clair, sombre, ou suit le système. */
export function applyMode(m: Mode) {
  const dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.mode = m === 'system' ? (dark ? 'dark' : 'light') : m;
}
