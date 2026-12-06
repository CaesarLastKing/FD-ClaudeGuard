/**
 * 统一 1.7px 描边工业风矢量图标（内联 SVG，零外部字体/CDN 依赖）
 */
const base = 'fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';

export const ICONS = {
  download: `<svg width="16" height="16" viewBox="0 0 24 24" ${base}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  shield: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  radar: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/></svg>`,
  audit: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><rect width="18" height="18" x="3" y="3" rx="2"/><path d="M7 8h10"/><path d="M7 12h6"/><path d="M7 16h4"/><circle cx="16.5" cy="15.5" r="2"/></svg>`,
  bolt: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
  hud: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><rect width="20" height="14" x="2" y="5" rx="3"/><circle cx="8" cy="12" r="2.5"/><path d="M13 10h5"/><path d="M13 14h3.5"/></svg>`,
  key: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>`,
  sun: `<svg width="15" height="15" viewBox="0 0 24 24" ${base}><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`,
  moon: `<svg width="15" height="15" viewBox="0 0 24 24" ${base}><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  copy: `<svg width="14" height="14" viewBox="0 0 24 24" ${base}><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`,
  check: `<svg width="14" height="14" viewBox="0 0 24 24" ${base}><polyline points="20 6 9 17 4 12"/></svg>`,
  github: `<svg width="15" height="15" viewBox="0 0 24 24" ${base}><path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4"/><path d="M9 18c-4.51 2-5-2-7-2"/></svg>`,
  external: `<svg width="13" height="13" viewBox="0 0 24 24" ${base}><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>`,
  terminal: `<svg width="15" height="15" viewBox="0 0 24 24" ${base}><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  expand: `<svg width="14" height="14" viewBox="0 0 24 24" ${base}><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>`,
  close: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  chevronLeft: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><polyline points="15 18 9 12 15 6"/></svg>`,
  chevronRight: `<svg width="18" height="18" viewBox="0 0 24 24" ${base}><polyline points="9 18 15 12 9 6"/></svg>`,
  chevronDown: `<svg width="14" height="14" viewBox="0 0 24 24" ${base}><polyline points="6 9 12 15 18 9"/></svg>`,
  sparkles: `<svg width="14" height="14" viewBox="0 0 24 24" ${base}><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg>`,
};
