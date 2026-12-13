// Resolve plugins beside the selected ESLint installation. Never load a scanned project's config.
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const fromTool = createRequire(path.resolve(process.argv[2], "codesentinel.cjs"));
const { Linter } = fromTool("eslint");
const js = fromTool("@eslint/js");
const globals = fromTool("globals");
const security = fromTool("eslint-plugin-security");
const policy = require("./eslint-rules.json");
const filename = process.argv[3];
const jsx = filename.endsWith("x");
const ts = /\.tsx?$/.test(filename);
const languageOptions = {
  ecmaVersion: "latest",
  sourceType: filename.endsWith(".cjs") ? "commonjs" : "module",
  globals: { ...globals.browser, ...globals.node },
  parserOptions: { ecmaFeatures: { jsx } },
};
const plugins = { security };
const rules = { ...js.configs.recommended.rules, ...policy.rules };
if (ts) {
  languageOptions.parser = fromTool("@typescript-eslint/parser");
  // ESLint's built-in scope checks do not understand type declarations.
  rules["no-undef"] = "off";
  rules["no-unused-vars"] = "off";
}
if (jsx) {
  plugins.react = fromTool("eslint-plugin-react");
  Object.assign(rules, plugins.react.configs.recommended.rules, policy.overrides[0].rules);
}
const linter = new Linter();
const messages = linter.verify(fs.readFileSync(0, "utf8"), [{
  files: ["**/*.{js,cjs,mjs,jsx,ts,tsx}"], languageOptions, plugins, rules,
}], { filename });
process.stdout.write(JSON.stringify([{ messages }]));
