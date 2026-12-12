# The memscan website and its early-access API in one small image.
#   docker build -f site/Dockerfile -t memscan-site \
#     --build-arg SITE_URL=https://example.com --build-arg SITE_CONTACT=hello@example.com .
#   docker run -p 8080:8080 -v memscan-data:/data memscan-site
# Put a TLS-terminating proxy (or your platform's load balancer) in front of it; site/deploy/compose.yml
# does that with Caddy in one command.
FROM python:3.13-slim AS build
# The public address and the contact address are part of the pages (canonical links, the privacy page,
# security.txt), so they are fixed when the image is built. Empty means what site/site.toml says.
ARG SITE_URL=""
ARG SITE_CONTACT=""
ENV MEMSCAN_SITE_URL=$SITE_URL MEMSCAN_SITE_CONTACT=$SITE_CONTACT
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
# MEMSCAN_SITE_RUN_AS matters only where a platform starts the container as root to reach a volume it mounts
# as root (Railway does, with RAILWAY_RUN_UID=0): the server then gives its files to this user and serves as it.
ENV PORT=8080 MEMSCAN_SITE_DB=/data/waitlist.sqlite3 MEMSCAN_SITE_ACCESS_LOG=/data/logs/access.log \
    MEMSCAN_SITE_RUN_AS=nobody
EXPOSE 8080
HEALTHCHECK CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/health', timeout=3)"
CMD ["python", "-P", "site/server.py", "--host", "0.0.0.0", "--trust-proxy"]
