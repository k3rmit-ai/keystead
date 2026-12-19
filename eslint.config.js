// ESLint flat config for Keystead's TypeScript and JavaScript assets.
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['vendor/**', 'var/**', 'public/**', 'node_modules/**', 'assets/vendor/**', 'assets/build/**', 'build/**'] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
    },
  },
);
