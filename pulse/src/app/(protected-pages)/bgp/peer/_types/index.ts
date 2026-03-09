export interface BgpPeerStats {
    session_state: string
    uptime: string
    downtime: string
    router_id: string
    advertised: number
    received: number
}

export interface BgpPeer {
    asn: number
    address: string
    tenant_name: string
    session_state: string
    connected: boolean
    stats: BgpPeerStats
    route_types: string[]
}
