FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# O pacote é importado como `backend.*` — copiar preservando a estrutura.
COPY . /app/backend

ENV REPORTS_DIR=/app/reports
RUN mkdir -p /app/reports

EXPOSE 8000
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
