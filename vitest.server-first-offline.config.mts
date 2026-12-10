import {mergeConfig} from "vitest/config";
import project from "./vitest.config.mts";

export default mergeConfig(project, {
  test: { setupFiles: ["./test/server-first-offline-setup.ts"] },
});
