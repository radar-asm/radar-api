import eslint from "@eslint/js";
import tseslint from "typescript-eslint";
import eslintPluginPrettierRecommended from "eslint-plugin-prettier/recommended";

export default tseslint.config(
  // 1. Le decimos a ESLint qué archivos tiene que auditar
  {
    files: ["src/**/*.ts"],
  },
  // 2. Cargamos las reglas recomendadas de ESLint nativo y de TypeScript
  eslint.configs.recommended,
  ...tseslint.configs.recommended,
  // 3. Cargamos la configuración de Prettier (desactiva conflictos y mapea errores)
  eslintPluginPrettierRecommended,
  // 4. Tus reglas personalizadas para la trinchera del MVP
  {
    rules: {
      "prettier/prettier": "error",
      // Apagamos esto para que no te trabe el build si usás un 'any' estratégico con respuestas dinámicas de red
      "@typescript-eslint/no-explicit-any": "error",
      // Permite dejar variables declaradas sin usar si empiezan con guion bajo (ej: _req, _next)
      "@typescript-eslint/no-unused-vars": ["warn", { "argsIgnorePattern": "^_" }],
      // Te permite usar console.log, console.error y console.warn para el debugging en Docker
      //"no-console": ["warn", { "allow": ["warn", "error", "log"] }],
      "@typescript-eslint/explicit-function-return-type": [
        "error",
        {
          allowExpressions: false, // Ni siquiera permite omitirlo en inline callbacks
          allowTypedFunctionExpressions: false,
          allowHigherOrderFunctions: false,
          allowDirectConstAssertionInArrowFunctions: false,
        }
      ],
      "@typescript-eslint/explicit-module-boundary-types": "error"
    }
  },
  // 5. Archivos e infraestructura que queremos ignorar del análisis
  {
    ignores: ["dist/**", "node_modules/**", "coverage/**"]
  }
);
