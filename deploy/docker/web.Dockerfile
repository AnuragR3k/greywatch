# Greywatch web tier: builds the React console, then serves it with Caddy,
# which also enforces dashboard basic auth and injects the API token
# server-side (the browser never sees it).
FROM node:22-alpine AS build
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM caddy:2-alpine
COPY deploy/docker/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /src/frontend/dist /srv/greywatch
EXPOSE 8080
