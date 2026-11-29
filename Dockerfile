# syntax=docker/dockerfile:1
# Build stage: install pinned dependencies into a virtualenv.
FROM cgr.dev/chainguard/python:latest-dev@sha256:a940d25c3807f523fc5b9bd6e9af0b95f04483d60c7434cd365cdb6fece39cd5 AS build
WORKDIR /app
RUN python -m venv /app/venv
ENV PATH="/app/venv/bin:$PATH"
COPY app/requirements.txt .
RUN pip install --no-cache-dir --require-virtualenv -r requirements.txt \
 && pip uninstall -y pip  # pip (and its vendored setuptools) is not needed at runtime

# Runtime stage: minimal image (no shell, no package manager), non-root user.
FROM cgr.dev/chainguard/python:latest@sha256:f166d50e3c50e03e7648641203735fabb68d9f762e6739a15d4e2bde4ae2f24f
WORKDIR /app
COPY --from=build /app/venv /app/venv
COPY app/app.py app/config.py ./
COPY app/static ./static
ENV PATH="/app/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 65532:65532
EXPOSE 8080
HEALTHCHECK NONE
ENTRYPOINT ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--worker-tmp-dir", "/tmp", "app:app"]
