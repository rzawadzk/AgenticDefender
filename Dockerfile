FROM python:3.12-slim

WORKDIR /app

# System deps — curl for HEALTHCHECK
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agentic_defender ./agentic_defender
COPY configs ./configs

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://localhost:8080/healthz || exit 1

# Non-root user
RUN useradd -r -u 1001 defender && chown -R defender /app
USER defender

CMD ["python", "-m", "agentic_defender", "--serve", "-c", "configs/default.yaml", "--host", "0.0.0.0", "--port", "8080"]
