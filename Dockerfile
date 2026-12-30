FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY promptguard promptguard
RUN useradd --system guard
USER guard
EXPOSE 8000
CMD ["uvicorn", "promptguard.server:app", "--host", "0.0.0.0", "--port", "8000"]
