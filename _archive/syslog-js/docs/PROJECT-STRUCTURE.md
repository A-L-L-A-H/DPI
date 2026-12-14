# Project Structure

## 📁 Organized Directory Structure

```
syslog/
├── 📄 server.js                    # Main application server
├── 📄 package.json                 # Dependencies & scripts
├── 📄 pnpm-lock.yaml              # Lock file
├── 📄 .env                        # Environment variables
├── 📄 Dockerfile                  # Container configuration
│
├── 📁 src/                        # Source code
│   ├── 📁 modules/                # Core application modules
│   │   ├── 📄 config.js           # Configuration constants
│   │   ├── 📄 state.js            # Application state management
│   │   ├── 📄 utils.js            # Utility functions
│   │   ├── 📄 redis.js            # Redis connection & operations
│   │   ├── 📄 fingerprints.js     # Domain fingerprinting
│   │   ├── 📄 domainThreats.js    # Domain threat detection
│   │   ├── 📄 timeseries.js       # Time series data handling
│   │   ├── 📄 statsBuilder.js     # Statistics builder
│   │   └── 📄 senderHosts.js      # Sender host management
│   │
│   └── 📁 database/               # MaxMind GeoIP databases
│       ├── 📄 GeoLite2-ASN.mmdb
│       ├── 📄 GeoLite2-City.mmdb
│       └── 📄 GeoLite2-Country.mmdb
│
├── 📁 data/                       # Application data files
│   ├── 📄 extra.json              # Manual domain classifications
│   ├── 📄 ignoredDomains.json     # Domains to ignore
│   ├── 📄 senderHosts.json        # Sender host mappings
│   └── 📄 webhooks.json           # Webhook configurations
│
├── 📁 alert/                      # Webhook alert system
│   └── 📁 webhook/
│       ├── 📄 webhookConfig.js
│       ├── 📄 webhookEngine.js
│       ├── 📄 webhookRoutes.js
│       ├── 📄 webhookSender.js
│       └── 📄 webhooks.json
│
├── 📁 blocklists/                 # Threat blocklists
│   ├── 📁 cache/                  # Cached blocklist data
│   │   ├── 📄 Malware.json
│   │   ├── 📄 Phishing.json
│   │   ├── 📄 Spam.json
│   │   └── 📄 Tor.json
│   └── 📄 sources.json            # Blocklist sources config
│
├── 📁 public/                     # Web interface
│   └── 📄 index.html              # Dashboard HTML
│
├── 📁 scripts/                    # Utility scripts
│   ├── 📄 flush-redis.js          # Redis flush utility
│   └── 📄 trigger-alert.js        # Alert testing utility
│
└── 📁 docs/                       # Documentation
    ├── 📄 PROJECT-STRUCTURE.md    # This file
    ├── 📄 MEMORY-LEAK-FIX-APPLIED.md
    └── 📄 PROJECT-CLEANUP-SUMMARY.md
```

## ✅ **Status: All Issues Fixed**

After reorganization, all import paths have been corrected and the application runs successfully:
- ✅ Server starts without errors
- ✅ All modules load correctly  
- ✅ Docker configuration ready
- ✅ Development and production setups available

## 🎯 Organization Benefits

### ✅ **Clear Separation of Concerns**
- **src/modules/**: Core business logic modules
- **src/database/**: External database files
- **data/**: Application configuration & data
- **docs/**: All documentation in one place

### ✅ **Improved Maintainability**
- Related files grouped together
- Clear import paths
- Easier to navigate and understand

### ✅ **Better Development Experience**
- Logical folder structure
- Reduced root directory clutter
- Easier to find specific functionality

### ✅ **Production Ready**
- Clean deployment structure
- Proper separation of code and data
- Container-friendly organization

## 🔗 Import Path Examples

```javascript
// Core modules
import { API_PORT } from "./src/modules/config.js";
import { buildStatsPayload } from "./src/modules/statsBuilder.js";
import { lookupGeo } from "./src/modules/utils.js";

// Alert system
import { registerWebhookRoutes } from "./alert/webhook/webhookRoutes.js";

// Data files are referenced via config paths
// Database files are referenced via config constants
```

This organized structure makes the codebase more professional, maintainable, and easier to work with!