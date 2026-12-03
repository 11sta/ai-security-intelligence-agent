# Single image serving three processes: api / web / pipeline (selected by `command`)
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=Asia/Shanghai \
    PYTHONPATH=/srv

WORKDIR /srv

RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::Retries=0 -o Acquire::https::Timeout=20 update \
    && apt-get install -y --no-install-recommends gcc libpq-dev curl \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY requirements.linux-py312.txt ./
COPY shared ./shared
COPY app ./app
COPY web ./web
COPY pipeline ./pipeline
COPY configs ./configs
COPY scripts ./scripts
COPY .streamlit/config.toml ./.streamlit/config.toml
# Only versioned, explicitly selected demonstration fixtures; never local evidence.
COPY data/assets.csv data/golden_qa.jsonl ./data/

# Package index is overridable (regional mirror) but defaults to official PyPI so
# the image stays portable. Retries>0 only re-tries network-level failures; genuine
# resolution/build errors still fail the build.
ARG PIP_INDEX_URL="https://pypi.org/simple"

RUN pip install --retries 3 --timeout 30 --index-url "${PIP_INDEX_URL}" \
        --constraint requirements.linux-py312.txt . \
    && pip check

# Warm up: verify the package imports before the image is considered good
RUN python -c "import app.main, web, shared.models, scripts.check_env; print('image ok')"

EXPOSE 8000 8501

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
