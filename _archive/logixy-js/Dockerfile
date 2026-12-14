FROM node:20-alpine

# Install pnpm
RUN corepack enable && corepack prepare pnpm@latest --activate

# Set working directory
WORKDIR /app

# Copy package files
COPY package.json pnpm-lock.yaml* ./

# Install dependencies
RUN pnpm install --frozen-lockfile

# Copy source code
COPY src/ ./src/

# Expose ports
# API port: 3001
# Syslog UDP port: 5150
EXPOSE 3001 5150/udp

# Start the application
CMD ["pnpm", "start"]