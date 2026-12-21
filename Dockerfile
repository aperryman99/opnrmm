# syntax=docker/dockerfile:1
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.24-alpine AS build
WORKDIR /src
RUN apk add --no-cache make git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=docker
RUN make server agents VERSION=$VERSION

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 opnrmm && mkdir -p /data && chown opnrmm /data
COPY --from=build /src/dist/opnrmm-server /usr/local/bin/opnrmm-server
COPY --from=build /src/dist/agents /opt/opnrmm/agents
USER opnrmm
VOLUME /data
EXPOSE 8080
ENV OPNRMM_DATA=/data OPNRMM_AGENTS_DIR=/opt/opnrmm/agents OPNRMM_LISTEN=:8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8080/api/health || exit 1
ENTRYPOINT ["opnrmm-server", "run"]
