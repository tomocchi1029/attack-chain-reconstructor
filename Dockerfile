FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
COPY src/ src/
COPY README.md LICENSE ./

RUN pip install --no-cache-dir -e .

ENTRYPOINT ["acr"]
