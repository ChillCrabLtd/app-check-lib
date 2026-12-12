import { defineConfig } from 'astro/config';
import { satteri } from '@astrojs/markdown-satteri';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

const repository = 'https://github.com/ChillCrabLtd/app-check-lib';

// ```mermaid blocks become `<div class="mermaid" data-source="…">`, drawn on the client by
// src/components/Footer.astro. Running in Sätteri's mdast phase skips Expressive Code highlighting.
const mermaidPlugin = {
  name: 'mermaid-diagrams',
  /** @param {{ lang?: string | null; value: string }} node */
  code(node) {
    if (node.lang !== 'mermaid') return;
    return {
      type: 'paragraph',
      data: {
        hName: 'div',
        hProperties: {
          class: 'mermaid',
          'data-source': encodeURIComponent(node.value),
        },
      },
      children: [],
    };
  },
};

export default defineConfig({
  // Served from https://chillcrabltd.github.io/app-check-lib/.
  site: 'https://chillcrabltd.github.io',
  base: '/app-check-lib',
  markdown: {
    processor: satteri({
      mdastPlugins: [mermaidPlugin],
    }),
  },
  integrations: [
    starlight({
      title: '@chillcrab/app-check',
      description: 'Verify that API requests come from your genuine iOS and Android app on a real device.',
      logo: {
        src: './src/assets/logo.svg',
      },
      favicon: '/favicon.svg',
      social: [
        { icon: 'github', label: 'GitHub', href: repository },
        { icon: 'npm', label: 'npm', href: 'https://www.npmjs.com/package/@chillcrab/app-check' },
      ],
      editLink: {
        baseUrl: `${repository}/edit/main/docs/`,
      },
      lastUpdated: true,
      customCss: ['./src/styles/custom.css'],
      components: {
        Footer: './src/components/Footer.astro',
      },
      plugins: [starlightLinksValidator()],
      sidebar: [
        {
          label: 'Introduction',
          items: [
            { label: 'How it works', slug: 'guide/how-it-works' },
            { label: 'Getting started', slug: 'guide/getting-started' },
          ],
        },
        {
          label: 'Integration guide',
          items: [
            { label: 'Backend', slug: 'guide/backend' },
            { label: 'iOS app', slug: 'guide/ios' },
            { label: 'Android app', slug: 'guide/android' },
            { label: 'Development and testing', slug: 'guide/testing' },
            { label: 'Going to production', slug: 'guide/production' },
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'HTTP protocol', slug: 'reference/http-api' },
            { label: 'Error codes', slug: 'reference/errors' },
          ],
        },
        {
          label: 'Tools',
          items: [{ label: 'Skill for AI agents', slug: 'guide/ai-agents' }],
        },
      ],
    }),
  ],
});
