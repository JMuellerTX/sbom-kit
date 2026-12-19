# SBOM kit testbed - optional release/QA portal webhook stub (profile "mocks").
# Tag and index digest recorded 2026-11-28 from Docker Hub (python:3.12-slim).
FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.165.0 uvicorn==0.54.0 \
 && useradd --uid 10001 --create-home radar && mkdir -p /app/data && chown radar /app/data
COPY app.py /app/app.py
USER radar
EXPOSE 8084
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8084"]
