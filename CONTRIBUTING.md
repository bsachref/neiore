# Contributing

```bash
yarn install
yarn verify      # typecheck, lint, unit tests, e2e tests, build
```

- Unit tests live next to the code (`*.spec.ts`); end-to-end tests that boot a real Nest app are in `test/`.
- Use [conventional commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`...); releases are automated with Release Please.
- Security issues: see `docs/security.md`.
