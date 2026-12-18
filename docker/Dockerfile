# Build from the repo root: docker build -f docker/Dockerfile -t w3c-vc-implementation .
FROM python:3.13-slim-bookworm

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /uvx /bin/

WORKDIR /usr/src/app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

# Install dependencies first, so source changes don't invalidate this layer.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --extra aca-py --no-install-project

COPY w3c_vc_implementation/ w3c_vc_implementation/
RUN uv sync --locked --no-dev --extra aca-py

COPY docker/*.yml ./
ENV PATH="/usr/src/app/.venv/bin:$PATH"

ENTRYPOINT ["/bin/bash", "-c", "aca-py \"$@\"", "--"]
CMD ["start", "--arg-file", "default.yml"]
