/** @type {import('eslint').Linter.Config} */
module.exports = [
  {
    files: ["wess/core/scanner/**/*.js", "tests/node/**/*.js"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "script",
      globals: {
        module: "readonly",
        require: "readonly",
        __dirname: "readonly",
        console: "readonly",
        process: "readonly",
      },
    },
    rules: {
      "no-unused-vars": ["error", { argsIgnorePattern: "^_" }],
      "no-var": "error",
      "prefer-const": "error",
      eqeqeq: ["error", "smart"],
      curly: ["error", "multi-line"],
      "no-console": ["warn", { allow: ["log", "error"] }],
    },
  },
];
