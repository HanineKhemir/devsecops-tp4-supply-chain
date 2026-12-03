# syntax=docker/dockerfile:1
# Build stage: install pinned dependencies into a virtualenv.
FROM cgr.dev/chainguard/python:latest-dev@sha256:79cf63d11b9c9b0858e6b73eeff5a80d258ee590b99407cb4dd4690a90b257fc AS build
WORKDIR /app
RUN python -m venv /app/venv
ENV PATH="/app/venv/bin:$PATH"
COPY app/requirements.txt .
RUN pip install --no-cache-dir --require-virtualenv -r requirements.txt \
 && pip uninstall -y pip  # pip (and its vendored setuptools) is not needed at runtime

# Runtime stage: minimal image (no shell, no package manager), non-root user.
FROM cgr.dev/chainguard/python:latest@sha256:54479ac01996bc9a46d6766cbc7986d7f33f53cd57b1d50fba7b288ee7f06a2d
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
