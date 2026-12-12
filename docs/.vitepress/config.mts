import { defineConfig } from 'vitepress';

const repository = 'https://github.com/ChillCrabLtd/app-check-lib';

export default defineConfig({
  title: '@chillcrab/app-check',
  description: 'Verify that API requests come from your genuine iOS and Android app on a real device.',
  lang: 'en-US',
  // Served from https://chillcrabltd.github.io/app-check-lib/.
  base: '/app-check-lib/',
  cleanUrls: true,
  lastUpdated: true,
  head: [['link', { rel: 'icon', href: '/app-check-lib/favicon.svg', type: 'image/svg+xml' }]],

  markdown: {
    // ```mermaid blocks become diagrams, drawn in the browser by the theme (theme/index.ts).
    // The source goes in an attribute: Vue's template compiler would collapse its line breaks as text.
    config(md) {
      const fence = md.renderer.rules.fence!;
      md.renderer.rules.fence = (tokens, index, options, env, self) => {
        const token = tokens[index];
        if (token.info.trim() === 'mermaid') {
          return `<div class="mermaid" data-source="${encodeURIComponent(token.content)}"></div>`;
        }
        return fence(tokens, index, options, env, self);
      };
    },
  },

  themeConfig: {
    logo: '/favicon.svg',
    nav: [
      { text: 'How it works', link: '/guide/how-it-works' },
      { text: 'Guide', link: '/guide/getting-started' },
      { text: 'Reference', link: '/reference/http-api' },
      { text: 'AI agents', link: '/guide/ai-agents' },
      { text: 'npm', link: 'https://www.npmjs.com/package/@chillcrab/app-check' },
    ],
    sidebar: [
      {
        text: 'Introduction',
        items: [
          { text: 'How it works', link: '/guide/how-it-works' },
          { text: 'Getting started', link: '/guide/getting-started' },
        ],
      },
      {
        text: 'Integration guide',
        items: [
          { text: 'Backend', link: '/guide/backend' },
          { text: 'iOS app', link: '/guide/ios' },
          { text: 'Android app', link: '/guide/android' },
          { text: 'Development and testing', link: '/guide/testing' },
          { text: 'Going to production', link: '/guide/production' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'HTTP protocol', link: '/reference/http-api' },
          { text: 'Error codes', link: '/reference/errors' },
        ],
      },
      {
        text: 'Tools',
        items: [{ text: 'Skill for AI agents', link: '/guide/ai-agents' }],
      },
    ],
    socialLinks: [{ icon: 'github', link: repository }],
    editLink: { pattern: `${repository}/edit/main/docs/:path`, text: 'Edit this page on GitHub' },
    search: { provider: 'local' },
    outline: { level: [2, 3] },
    footer: { message: 'Released under the MIT License.' },
  },
});
