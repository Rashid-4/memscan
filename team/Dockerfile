# The memscan Team server in one small image. Build from the repository root:
#   docker build -f team/Dockerfile -t memscan-team .
#   docker run -p 127.0.0.1:8770:8770 -v memscan-team-data:/data \
#     -v "$PWD/team.toml:/etc/memscan-team/team.toml:ro" memscan-team
# In team.toml set host = "0.0.0.0" and data = "/data", leave port at 8770 (the health check below asks
# there), and put a TLS-terminating proxy in front. `docker stop` sends SIGTERM, which stops it cleanly.
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY team ./team
RUN python -m pip install --no-cache-dir --prefix=/install . ./team

FROM python:3.13-slim
COPY --from=build /install /usr/local
RUN mkdir /data && chown nobody /data
USER nobody
WORKDIR /data
VOLUME /data
ENV PYTHONUNBUFFERED=1
EXPOSE 8770
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8770/api/health', timeout=3)"
ENTRYPOINT ["memscan-team", "--config", "/etc/memscan-team/team.toml"]
CMD ["serve"]
