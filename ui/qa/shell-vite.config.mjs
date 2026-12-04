// Development shell fixture: retain the production task bridge and app entry.
import { mergeConfig } from "vite";
import base from "../vite.config.mjs";
export default mergeConfig(base, {
  // The HTTP-only shell proxy does not implement Vite WebSocket upgrades.
  server: { hmr: false },
  optimizeDeps: {
    noDiscovery: true,
    include: [
      "vue",
      "vue-router",
      "vuex",
      "vue-i18n",
      "@carbon/vue",
      "lottie-web-vue",
      "lottie-web",
      "await-to-js",
      "axios",
      "warning",
      "warning/browser.js",
      "vue-axios",
      "vue-date-fns",
      "vue-debounce",
      "lodash.debounce",
      "lodash.throttle",
      "@carbon/vue > carbon-components > flatpickr",
      "@carbon/vue > flatpickr",
      "@carbon/vue > flatpickr/dist/l10n/index",
      "@carbon/vue > flatpickr/dist/plugins/rangePlugin",
    ],
  },
});
