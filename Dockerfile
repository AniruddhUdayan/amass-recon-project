FROM node:20-bullseye-slim

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && ln -s /usr/bin/python3 /usr/bin/python

WORKDIR /app

COPY express-api/package*.json ./express-api/

WORKDIR /app/express-api
RUN npm ci --only=production

WORKDIR /app
COPY python-script/requirements.txt ./python-script/

RUN pip3 install --no-cache-dir -r python-script/requirements.txt

COPY express-api/ ./express-api/
COPY python-script/ ./python-script/
COPY amass.exe ./amass.exe
COPY config.yaml ./config.yaml

RUN mkdir -p /app/outputs

EXPOSE 3000

WORKDIR /app/express-api

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD node -e "require('http').get('http://localhost:3000/health', (r) => {process.exit(r.statusCode === 200 ? 0 : 1)})"

CMD ["node", "server.js"]
