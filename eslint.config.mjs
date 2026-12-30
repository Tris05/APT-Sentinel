import { FlatCompat } from "@eslint/eslintrc"

const compat = new FlatCompat({ baseDirectory: import.meta.dirname })

const config = [
  { ignores: [".next/**", "node_modules/**", "next-env.d.ts"] },
  ...compat.extends("next/core-web-vitals", "next/typescript"),
  {
    rules: {
      // Images are served unoptimized (see next.config.mjs), so next/image adds nothing.
      "@next/next/no-img-element": "off",
    },
  },
]

export default config
