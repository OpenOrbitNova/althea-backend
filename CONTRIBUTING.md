# Contributing to Alethia Backend

## Guidelines

1. **Strict TypeScript**: Maintain type safety and avoid using `any`.
2. **Domain Architecture**: Keep domain code cleanly partitioned in `src/modules/<module>`.
3. **Contract Ownership**: Backend owns the OpenAPI specification. All exposed endpoints must conform to contracts.
4. **Header Validation**: All HTTP tests must supply `urc`, `unique-reference-code`, and `clientTimestamp`.
5. **Testing**: Add unit tests in `tests/unit/` and integration tests in `tests/integration/`. Ensure all tests pass before submitting changes.
