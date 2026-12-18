# Build from this folder: docker build -t did-resolver .
FROM python:3.13-slim-bookworm

COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /uvx /bin/

WORKDIR /usr/src/app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY did_resolver/ did_resolver/
RUN uv sync --locked --no-dev

ENV PATH="/usr/src/app/.venv/bin:$PATH" \
    PORT=8000
EXPOSE 8000

# AGENT_VCALM_URL must be set, for example -e AGENT_VCALM_URL=http://agent:8080
CMD ["did-resolver"]
