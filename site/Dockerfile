# The memscan website and its early-access API in one small image.
#   docker build -f site/Dockerfile -t memscan-site .
#   docker run -p 8080:8080 -v memscan-data:/data memscan-site
# Put a TLS-terminating proxy (or your platform's load balancer) in front of it.
FROM python:3.13-slim AS build
WORKDIR /src
COPY src ./src
COPY examples ./examples
COPY site ./site
COPY LICENSE ./LICENSE
RUN python -P site/build.py

FROM python:3.13-slim
WORKDIR /app
COPY --from=build /src/site/dist ./site/dist
COPY site/server.py ./site/server.py
RUN mkdir /data && chown nobody /data
USER nobody
ENV PORT=8080 MEMSCAN_SITE_DB=/data/waitlist.sqlite3
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/health', timeout=3)"
CMD ["python", "-P", "site/server.py", "--host", "0.0.0.0", "--trust-proxy"]
