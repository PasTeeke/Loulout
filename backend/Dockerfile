# Louloute — image backend (API + interface intégrée). Volontairement légère :
# Node + Prisma. La brique SIEM est un service séparé (docker-compose.siem.yml).
FROM node:24-bookworm-slim

ENV NODE_ENV=production
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends openssl tini ca-certificates \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev || npm install --omit=dev

COPY prisma ./prisma
RUN npx prisma generate

COPY src ./src
COPY public ./public
COPY docker-entrypoint.sh ./docker-entrypoint.sh
RUN chmod +x docker-entrypoint.sh

RUN useradd -r -u 10001 louloute && mkdir -p /data && chown -R louloute:louloute /app /data
USER louloute
VOLUME ["/data"]

EXPOSE 9000
ENTRYPOINT ["/usr/bin/tini", "--", "./docker-entrypoint.sh"]
