# Multi-stage build for optimized image
FROM node:20-bullseye-slim

# Install Python and system dependencies
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy package files for Node.js
COPY express-api/package*.json ./express-api/

# Install Node.js dependencies
WORKDIR /app/express-api
RUN npm ci --only=production

# Copy Python requirements
WORKDIR /app
COPY python-script/requirements.txt ./python-script/

# Install Python dependencies
RUN pip3 install --no-cache-dir -r python-script/requirements.txt

# Copy application code
COPY express-api/ ./express-api/
COPY python-script/ ./python-script/
COPY amass.exe ./amass.exe
COPY config.yaml ./config.yaml

# Create outputs directory
RUN mkdir -p /app/outputs

# Expose port
EXPOSE 3000

# Set working directory to express-api
WORKDIR /app/express-api

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD node -e "require('http').get('http://localhost:3000/health', (r) => {process.exit(r.statusCode === 200 ? 0 : 1)})"

# Start the server
CMD ["node", "server.js"]
