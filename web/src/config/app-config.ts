import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Martex",
  version: packageJson.version,
  copyright: `© ${currentYear}, Martex.`,
  meta: {
    title: t("Martex — Autonomous Penetration Testing Console"),
    description: t("Console for the LLM-driven autonomous penetration testing system"),
  },
};
