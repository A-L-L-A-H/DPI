export interface RtbhRoute {
    prefix: string
    source: 'dynamic' | 'static' | 'api'
    expires_at?: string // ISO timestamp
    created_at?: string
    nexthop?: string
}

export interface SyslogStats {
    count: number
    last_sync: string
    last_status: 'success' | 'error'
}

export interface RtbhStats {
    route_count: number
    dynamic_routes_count: number
    peer_count: number
    connected_peers: number
    local_as?: number
    router_id?: string
    syslog_stats?: SyslogStats
}

export interface RtbhLog {
    timestamp: string
    type: 'info' | 'warning' | 'error' | 'danger'
    message: string
}

export interface RtbhConfig {
    local_as: number
    router_id: string
    dynamic_duration: number
    min_threat_score: number
}

export interface AddRoutePayload {
    prefix: string
    source?: string // default 'api'
    duration?: number // minutes
}
