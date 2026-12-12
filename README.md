# Qordex

Open-core autonomous, quantum-safe infrastructure operations OS.

## Local database

```bash
cp infra/.env.example infra/.env          # set POSTGRES_PASSWORD (no default in the code)
docker compose -f infra/docker-compose.yml --profile core up -d --build
export QORDEX_DB_URL=postgresql://qordex:<password>@127.0.0.1:5432/qordex
cd py-adapters && uv run qordex-migrate   # applies infra/migrations/NNNN_*.sql in order
```

The image (`infra/postgis/Dockerfile`) is PostGIS 16-3.7 on Debian with the
`h3` extension. A database created earlier by the old init scripts is
marked as up to date once, then upgraded:

```bash
uv run qordex-migrate --baseline 0003 && uv run qordex-migrate
```

Never edit an applied migration: add a new numbered file.

## Post-quantum deadlines

`py-adapters/src/qordex_adapters/pqc/policy.json` is the only place the
dates live (NIST IR 8547: RSA, ECDSA, EdDSA, DH and ECDH of every size are
deprecated after 2030-12-31 and disallowed after 2035-12-31). Each crypto
finding says whether its value was `observed` in the export, `inferred`
from a vendor default, or `unknown`.

## License

Apache License 2.0, see [LICENSE](LICENSE).
