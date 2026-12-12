// The default theme, plus Mermaid diagrams: config.mts turns ```mermaid blocks into
// `<div class="mermaid" data-source="…">` (the source, URI-encoded), and this draws them once
// a page is shown, again after each navigation, and again when the colour theme switches.

import DefaultTheme from 'vitepress/theme';
import { useData, useRoute, type Theme } from 'vitepress';
import { nextTick, onMounted, watch } from 'vue';
import './custom.css';

async function drawDiagrams(dark: boolean): Promise<void> {
  const nodes = [...document.querySelectorAll<HTMLElement>('.vp-doc .mermaid')];
  if (nodes.length === 0) return;
  for (const node of nodes) {
    node.removeAttribute('data-processed');
    node.textContent = decodeURIComponent(node.dataset.source ?? '');
  }
  const { default: mermaid } = await import('mermaid');
  mermaid.initialize({ startOnLoad: false, theme: dark ? 'dark' : 'neutral', securityLevel: 'strict' });
  await mermaid.run({ nodes });
}

export default {
  extends: DefaultTheme,
  setup() {
    const route = useRoute();
    const { isDark } = useData();
    const draw = () => nextTick(() => drawDiagrams(isDark.value));
    onMounted(draw);
    watch(() => route.path, draw);
    watch(isDark, draw);
  },
} satisfies Theme;
