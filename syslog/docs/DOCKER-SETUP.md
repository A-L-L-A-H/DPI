# Docker Setup Guide

## 🐳 Quick Start

### 1. Production Deployment
```bash
# Clone and setup
git clone <repository>
cd syslog

# Copy environment file
cp .env.example .env
# Edit .env with your configuration

# Build and start services
docker-compose up -d

# Check status
docker-compose ps
docker-compose logs -f syslog-app
```

### 2. Development Setup
```bash
# Start with development overrides
docker-compose -f docker-compose.yml -f docker-compose.dev.yml up

# Or use npm script
npm run docker:dev
```

## 📋 Available Services

### Main Application (`syslog-app`)
- **Port 3000**: HTTP API & Web Dashboard
- **Port 514/UDP**: Syslog listener
- **Health Check**: `http://localhost:3000/health`

### Redis (`redis`)
- **Port 6379**: Redis server
- **Persistent storage**: `redis-data` volume
- **Configuration**: `redis.conf`

### Redis Commander (`redis-commander`) - Optional
- **Port 8081**: Redis management UI
- **Access**: `http://localhost:8081`
- **Enable**: `docker-compose --profile tools up`

## 🔧 Configuration

### Environment Variables
```bash
# Server
API_PORT=3000
UDP_PORT=514
NODE_ENV=production

# Redis
REDIS_URL=redis://redis:6379

# Memory Management
MEMORY_PRESSURE_THRESHOLD=0.85
UDP_RATE_LIMIT=1000
```

### Volume Mounts
```yaml
volumes:
  - ./data:/app/data                    # Application data
  - ./blocklists/cache:/app/blocklists/cache  # Blocklist cache
  - ./logs:/app/logs                    # Application logs (optional)
```

## 🚀 NPM Scripts

```bash
# Docker management
npm run docker:build    # Build images
npm run docker:up       # Start production
npm run docker:down     # Stop all services
npm run docker:logs     # View app logs
npm run docker:dev      # Start development

# Application
npm run trigger:alert   # Test alert system
npm run redis:flush     # Clear Redis data
```

## 📊 Monitoring

### Health Checks
```bash
# Application health
curl http://localhost:3000/health

# Redis health
docker-compose exec redis redis-cli ping

# Container status
docker-compose ps
```

### Logs
```bash
# Application logs
docker-compose logs -f syslog-app

# Redis logs
docker-compose logs -f redis

# All services
docker-compose logs -f
```

## 🔒 Security

### Production Checklist
- [ ] Set strong Redis password in `redis.conf`
- [ ] Configure firewall for ports 3000, 514
- [ ] Use environment variables for secrets
- [ ] Enable Redis AUTH
- [ ] Disable dangerous Redis commands
- [ ] Set up log rotation
- [ ] Configure reverse proxy (nginx/traefik)

### Redis Security
```bash
# In redis.conf
requirepass your_strong_password_here
rename-command FLUSHDB ""
rename-command FLUSHALL ""
rename-command DEBUG ""
```

## 🐛 Troubleshooting

### Common Issues

**Port 514 Permission Denied**
```bash
# Run with privileged mode or use port > 1024
sudo docker-compose up
# Or change UDP_PORT=5140 in .env
```

**Redis Connection Failed**
```bash
# Check Redis container
docker-compose logs redis
docker-compose exec redis redis-cli ping
```

**Memory Issues**
```bash
# Check memory usage
docker stats
# Adjust Redis maxmemory in redis.conf
```

**File Permissions**
```bash
# Fix data directory permissions
sudo chown -R 1000:1000 data/
sudo chown -R 1000:1000 blocklists/cache/
```

## 📈 Performance Tuning

### Resource Limits
```yaml
services:
  syslog-app:
    deploy:
      resources:
        limits:
          memory: 1G
          cpus: '1.0'
        reservations:
          memory: 512M
          cpus: '0.5'
```

### Redis Optimization
```bash
# In redis.conf
maxmemory 512mb
maxmemory-policy allkeys-lru
save 900 1
save 300 10
save 60 10000
```

This setup provides a production-ready, scalable deployment with proper monitoring and security considerations.