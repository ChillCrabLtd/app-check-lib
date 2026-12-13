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

// Open external Markdown/MDX links in a new tab while keeping internal doc navigation in-tab.
const externalLinksPlugin = {
  name: 'external-links',
  element: {
    filter: ['a'],
    /** @param {any} node @param {any} ctx */
    visit(node, ctx) {
      const href = node.properties?.href;
      if (
        typeof href === 'string' &&
        /^https?:\/\//.test(href) &&
        !/^https:\/\/chillcrabltd\.github\.io(\/|$)/.test(href)
      ) {
        ctx.setProperty(node, 'target', '_blank');
        ctx.setProperty(node, 'rel', 'noopener noreferrer');
      }
    },
  },
};

export default defineConfig({
  // Served from https://chillcrabltd.github.io/app-check-lib/.
  site: 'https://chillcrabltd.github.io',
  base: '/app-check-lib',
  markdown: {
    processor: satteri({
      mdastPlugins: [mermaidPlugin],
      hastPlugins: [externalLinksPlugin],
    }),
  },
  integrations: [
    starlight({
      title: '@chillcrab/app-check',
      description: 'Verify that API requests come from your genuine iOS and Android app on a real device.',
      defaultLocale: 'root',
      locales: {
        root: { label: 'English', lang: 'en' },
        vi: { label: 'Tiếng Việt', lang: 'vi' },
        'zh-cn': { label: '简体中文', lang: 'zh-CN' },
        ja: { label: '日本語', lang: 'ja' },
        fr: { label: 'Français', lang: 'fr' },
        es: { label: 'Español', lang: 'es' },
      },
      logo: {
        src: './src/assets/logo.svg',
      },
      favicon: '/favicon.svg',
      social: [
        { icon: 'github', label: 'GitHub', href: repository },
        { icon: 'npm', label: 'npm', href: 'https://www.npmjs.com/package/@chillcrab/app-check' },
      ],
      lastUpdated: true,
      customCss: ['./src/styles/custom.css'],
      components: {
        Footer: './src/components/Footer.astro',
        SocialIcons: './src/components/SocialIcons.astro',
      },
      plugins: [starlightLinksValidator()],
      sidebar: [
        {
          label: 'Introduction',
          translations: {
            vi: 'Giới thiệu',
            'zh-CN': '简介',
            ja: 'はじめに',
            fr: 'Introduction',
            es: 'Introducción',
          },
          items: [
            { slug: 'guide/how-it-works' },
            { slug: 'guide/story' },
            { slug: 'guide/cryptography' },
            { slug: 'guide/getting-started' },
          ],
        },
        {
          label: 'Integration guide',
          translations: {
            vi: 'Hướng dẫn tích hợp',
            'zh-CN': '集成指南',
            ja: '導入ガイド',
            fr: "Guide d'intégration",
            es: 'Guía de integración',
          },
          items: [
            { slug: 'guide/backend' },
            { slug: 'guide/ios' },
            { slug: 'guide/android' },
            { slug: 'guide/testing' },
            { slug: 'guide/production' },
          ],
        },
        {
          label: 'Reference',
          translations: {
            vi: 'Tham chiếu',
            'zh-CN': '参考',
            ja: 'リファレンス',
            fr: 'Référence',
            es: 'Referencia',
          },
          items: [
            { slug: 'reference/http-api' },
            { slug: 'reference/errors' },
          ],
        },
        {
          label: 'Tools',
          translations: {
            vi: 'Công cụ',
            'zh-CN': '工具',
            ja: 'ツール',
            fr: 'Outils',
            es: 'Herramientas',
          },
          items: [{ slug: 'guide/ai-agents' }],
        },
      ],
    }),
  ],
});
