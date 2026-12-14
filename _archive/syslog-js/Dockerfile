# Use the official Node.js 20 image as the base image
FROM node:20-alpine

# Set the working directory in the container
WORKDIR /app

# Install curl for healthcheck
RUN apk add --no-cache curl

# Copy package.json and pnpm-lock.yaml into the container
COPY package.json ./
COPY pnpm-lock.yaml ./

# Install pnpm globally
RUN npm install -g pnpm

# Install dependencies using pnpm
RUN pnpm install --frozen-lockfile

# Copy the rest of the application code into the container
COPY . .

# Create logs directory
RUN mkdir -p logs

# Expose the port the app runs on
EXPOSE 3000
EXPOSE 514/udp

# Add healthcheck with longer timeout for startup
HEALTHCHECK --interval=30s --timeout=30s --start-period=120s --retries=5 \
  CMD curl -f http://localhost:3000/health || exit 1

# Command to run the application
CMD ["pnpm", "start"]