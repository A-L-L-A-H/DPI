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

export interface AddPeerPayload {
    address: string
    asn: number
    tenant_name?: string
    route_types?: string[]
}

export interface UpdatePeerPayload extends AddPeerPayload {
    old_address: string
}
