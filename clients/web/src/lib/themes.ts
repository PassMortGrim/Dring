// Thèmes d'interface disponibles (boutons dans la barre latérale).
export const THEMES = ['dring', 'discord', 'signal', 'whatsapp', 'telegram'] as const;
export type Theme = (typeof THEMES)[number];

export const THEME_LABELS: Record<Theme, string> = {
  dring: 'Dring',
  discord: 'Discord',
  signal: 'Signal',
  whatsapp: 'WhatsApp',
  telegram: 'Telegram'
};

// Mode d'affichage : clair, sombre, ou suit la préférence système.
export type Mode = 'light' | 'dark' | 'system';
