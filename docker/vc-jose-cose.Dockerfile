# The VC JOSE COSE command line, for the W3C vc-jose-cose-test-suite.
# Build from the repo root:
#   docker build -f docker/vc-jose-cose.Dockerfile -t w3c-vc-implementation-jose-cose .
# Run: docker run --rm -v $PWD/tests:/tests w3c-vc-implementation-jose-cose issue \
#   --input /tests/input/credential-minimal.json --key /tests/input/vm-p256.json \
#   --feature credential_jose --output /tests/output/1.json
FROM python:3.13-slim-bookworm

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /uvx /bin/

WORKDIR /usr/src/app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --extra aca-py --no-install-project

COPY w3c_vc_implementation/ w3c_vc_implementation/
RUN uv sync --locked --no-dev --extra aca-py

ENV PATH="/usr/src/app/.venv/bin:$PATH"

ENTRYPOINT ["python", "-m", "w3c_vc_implementation.specs.vc_jose_cose.cli"]
