## 1. Arsitektur Design

```mermaid
graph TD
    A[User Browser] --> B[Next.js Frontend Application]
    B --> C[Shadcn UI Components]
    B --> D[API Routes]
    D --> E[BGP-RTBH Service]
    D --> F[NetFlow Engine]
    D --> G[Syslog Service]
    D --> H[Supabase Database]

    subgraph "Frontend Layer"
        B
        C
    end

    subgraph "API Layer"
        D
    end

    subgraph "External Services"
        E
        F
        G
    end

    subgraph "Data Layer"
        H
    end
```

## 2. Deskripsi Teknologi

- Frontend: Next.js@14 + TypeScript + Tailwind CSS + Shadcn UI
- Initialization Tool: create-next-app
- Backend: Next.js API Routes
- Database: Supabase (PostgreSQL)
- State Management: Zustand
- HTTP Client: Axios
- Form Handling: React Hook Form + Zod

## 3. Definisi Route

| Route | Tujuan |
|-------|---------|
| / | Halaman utama dashboard dengan overview semua layanan |
| /auth/login | Halaman login untuk autentikasi |
| /dashboard | Dashboard utama dengan widget-widget monitoring |
| /bgp-rtbh | Manajemen BGP RTBH - daftar prefix, trigger, dan status |
| /netflow | Analisis NetFlow - traffic pattern, top talkers, anomaly detection |
| /syslog | Koleksi dan analisis log sistem - filtering, search, alerting |
| /settings | Pengaturan aplikasi dan integrasi layanan |
| /api/auth/* | API endpoints untuk autentikasi |
| /api/bgp/* | API endpoints untuk BGP RTBH management |
| /api/netflow/* | API endpoints untuk NetFlow data |
| /api/syslog/* | API endpoints untuk syslog management |

## 4. Definisi API

### 4.1 Core API

**Autentikasi User**
```
POST /api/auth/login
```

Request:
| Param Name | Param Type | isRequired | Description |
|-----------|-------------|-------------|-------------|
| email | string | true | Email user |
| password | string | true | Password user |

Response:
| Param Name | Param Type | Description |
|-----------|-------------|-------------|
| token | string | JWT token untuk autentikasi |
| user | object | Data user yang login |

Contoh:
```json
{
  "email": "admin@soc.com",
  "password": "securepassword"
}
```

**BGP RTBH Management**
```
GET /api/bgp/prefixes
POST /api/bgp/trigger
DELETE /api/bgp/prefixes/:id
```

**NetFlow Data**
```
GET /api/netflow/traffic
GET /api/netflow/anomalies
GET /api/netflow/top-talkers
```

**Syslog Management**
```
GET /api/syslog/logs
POST /api/syslog/filter
GET /api/syslog/alerts
```

## 5. Diagram Arsitektur Server

```mermaid
graph TD
    A[Client / Frontend] --> B[Next.js API Routes]
    B --> C[Service Layer]
    C --> D[External Service Adapters]
    C --> E[Database Layer]
    D --> F[BGP-RTBH Service]
    D --> G[NetFlow Engine]
    D --> H[Syslog Service]

    subgraph "Server - Next.js"
        B
        C
        D
        E
    end
```

## 6. Model Data

### 6.1 Definisi Model Data

```mermaid
erDiagram
    USER ||--o{ BGP_PREFIX : manages
    USER ||--o{ NETFLOW_DATA : views
    USER ||--o{ SYSLOG_ENTRY : monitors
    BGP_PREFIX ||--o{ BGP_TRIGGER : has
    NETFLOW_DATA ||--o{ TRAFFIC_ANOMALY : detects

    USER {
        UUID id PK
        string email
        string password_hash
        string name
        string role
        timestamp created_at
        timestamp updated_at
    }
    
    BGP_PREFIX {
        UUID id PK
        string prefix
        string description
        string status
        UUID user_id FK
        timestamp created_at
        timestamp updated_at
    }
    
    BGP_TRIGGER {
        UUID id PK
        UUID prefix_id FK
        string trigger_type
        string reason
        timestamp triggered_at
        string triggered_by
    }
    
    NETFLOW_DATA {
        UUID id PK
        string source_ip
        string dest_ip
        integer bytes
        integer packets
        timestamp timestamp
        string protocol
    }
    
    TRAFFIC_ANOMALY {
        UUID id PK
        UUID netflow_id FK
        string anomaly_type
        float severity
        string description
        timestamp detected_at
    }
    
    SYSLOG_ENTRY {
        UUID id PK
        string facility
        string severity
        string message
        string source_host
        timestamp timestamp
        JSON metadata
    }
```

### 6.2 Data Definition Language

**Tabel User**
```sql
-- create table
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    name VARCHAR(100) NOT NULL,
    role VARCHAR(20) DEFAULT 'operator' CHECK (role IN ('admin', 'operator', 'viewer')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- create index
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);
```

**Tabel BGP Prefixes**
```sql
-- create table
CREATE TABLE bgp_prefixes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    prefix CIDR NOT NULL,
    description TEXT,
    status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'blocked', 'pending')),
    user_id UUID REFERENCES users(id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- create index
CREATE INDEX idx_bgp_prefixes_status ON bgp_prefixes(status);
CREATE INDEX idx_bgp_prefixes_user_id ON bgp_prefixes(user_id);
```

**Tabel NetFlow Data**
```sql
-- create table
CREATE TABLE netflow_data (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_ip INET NOT NULL,
    dest_ip INET NOT NULL,
    bytes BIGINT NOT NULL,
    packets INTEGER NOT NULL,
    protocol VARCHAR(10),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- create index
CREATE INDEX idx_netflow_source_ip ON netflow_data(source_ip);
CREATE INDEX idx_netflow_dest_ip ON netflow_data(dest_ip);
CREATE INDEX idx_netflow_timestamp ON netflow_data(timestamp);
```

**Tabel Syslog Entries**
```sql
-- create table
CREATE TABLE syslog_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    facility VARCHAR(50),
    severity VARCHAR(20) CHECK (severity IN ('emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug')),
    message TEXT NOT NULL,
    source_host VARCHAR(255),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- create index
CREATE INDEX idx_syslog_severity ON syslog_entries(severity);
CREATE INDEX idx_syslog_timestamp ON syslog_entries(timestamp);
CREATE INDEX idx_syslog_source_host ON syslog_entries(source_host);
```

-- Grant permissions
GRANT SELECT ON users TO anon;
GRANT ALL PRIVILEGES ON users TO authenticated;
GRANT SELECT ON bgp_prefixes TO anon;
GRANT ALL PRIVILEGES ON bgp_prefixes TO authenticated;
GRANT SELECT ON netflow_data TO anon;
GRANT ALL PRIVILEGES ON netflow_data TO authenticated;
GRANT SELECT ON syslog_entries TO anon;
GRANT ALL PRIVILEGES ON syslog_entries TO authenticated;