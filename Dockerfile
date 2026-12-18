FROM python:3.15-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY intel intel
RUN useradd -r -u 1000 app && mkdir data && python -m intel fetch && python -m intel ingest \
    && rm data/*.json && chown -R app data
USER app
ENV INTEL_DB=/app/data/attack.db KEV_REFRESH_HOURS=6
EXPOSE 8000
HEALTHCHECK CMD python -c "import os,urllib.request as u;u.urlopen('http://localhost:%s/health'%os.environ.get('PORT','8000'))"
CMD ["sh", "-c", "exec uvicorn intel.api:app --host 0.0.0.0 --port ${PORT:-8000} --no-access-log"]
