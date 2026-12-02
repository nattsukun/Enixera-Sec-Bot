FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENIXERA_DB_BACKEND=sqlite \
    ENIXERA_STATE_DB=/app/data/enixera_state.db

COPY pyproject.toml README.md LICENSE ./
COPY enixera_sec_bot ./enixera_sec_bot
COPY collectors ./collectors
COPY migrations ./migrations

RUN pip install --no-cache-dir -e ".[ssh,postgres]" \
    && mkdir -p /app/data /app/.enixera_vault /app/reports

EXPOSE 4788
CMD ["enixera-sec-bot", "dashboard", "--host", "0.0.0.0", "--port", "4788"]
