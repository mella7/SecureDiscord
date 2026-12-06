# One image, two roles: the web tier (default) and the CA worker (command: securediscord-ca).
FROM python:3.15-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY securediscord ./securediscord
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.15-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin sd \
 && mkdir -p /var/lib/securediscord/ca \
 && chown sd:sd /var/lib/securediscord/ca \
 && chmod 700 /var/lib/securediscord/ca
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels
USER sd
WORKDIR /app
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
# gthread: every open chat tab holds one SSE stream, so we want cheap threads rather than processes
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--worker-class", "gthread", "--workers", "2", "--threads", "32", \
     "--graceful-timeout", "5", "--no-control-socket", "--access-logfile", "-", "securediscord.web.wsgi:app"]
