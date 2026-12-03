FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# The CVE List V5 collector shells out to git at runtime (clone/fetch/diff/show), and
# HTTPS clones need a trust store — neither ships with the slim base image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system app && useradd --system --gid app --home-dir /app app

# Runtime/build dependencies are derived from the single manifest. Source/doc/test
# edits do not invalidate this expensive layer; no BuildKit cache mount is needed.
COPY pyproject.toml ./
COPY scripts/install_build_dependencies.py /tmp/install_build_dependencies.py
ARG A_RUNTIME_EXTRA=c-runtime
RUN python /tmp/install_build_dependencies.py --extra "$A_RUNTIME_EXTRA"

COPY . .
# data/ is docker-ignored, so create the runtime directories here: a named volume
# mounted onto a path that already exists inherits its ownership (app:app), whereas a
# fresh mount point would be root-owned and unwritable by the non-root user.
RUN python -m pip install --disable-pip-version-check --no-index --no-deps --no-build-isolation . \
    && python -m pip check \
    && mkdir -p /app/data/raw /app/data/repos /app/data/pipeline-review \
    && chown -R app:app /app

USER app

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
