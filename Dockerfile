# Multi-stage Dockerfile for alethia-backend
FROM node:20-alpine AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src/ ./src/

RUN npm run build

# Production runtime stage
FROM node:20-alpine AS runner

RUN apk add --no-cache curl

WORKDIR /app

ENV NODE_ENV=production

COPY package*.json ./
RUN npm ci --only=production

COPY --from=builder /app/dist ./dist

ARG ENV_FILE=alethia-backend-uat.env
COPY ${ENV_FILE} ./.env

EXPOSE 5001

CMD ["node", "dist/server.js"]
