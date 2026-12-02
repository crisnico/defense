FROM python:3.11-slim-bookworm

WORKDIR /app
COPY . /app

ENV SPECTRUM_PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1

CMD ["python", "spectrum_server.py"]
