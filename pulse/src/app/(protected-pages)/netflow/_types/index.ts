export interface FlowRecord {
    SrcIP: number
    DstIP: number
    SrcPort: number
    DstPort: number
    FlowVersion: number
    ExporterDomainID: number
    ExporterVendor: string
    Protocol: number
    Packets: number
    Bytes: number
    Timestamp: number
    TCPFlags: number
}

export interface TrafficStats {
    SrcIP: number
    PPS: number
    BPS: number
    Flows: number
    FlowVersion: number
    ExporterDomainID: number
    ExporterVendor: string
    LastSeen: number
    UDPPackets: number
    TCPPackets: number
    ICMPPackets: number
    SYNPackets: number
    DNSPackets: number
    NTPPackets: number
}

export interface AttackEvent {
    IP?: number
    SrcIP: number
    DstIP: number
    AttackType: string
    PPS: number
    BPS: number
    Timestamp: number
    Details: Record<string, any>
}

export interface TopTalker {
    Item: string // IP or Port
    Count: number
}

export interface PipelineDiagnostics {
    collector: any
    parser: any
    netflow_v5: any
    netflow_v9: any
    ipfix: any
    analyzer: any
    detector: any
}

export interface DashboardStats {
    stats: Record<string, TrafficStats>
    returned: number
    total_active_sources: number
}

export interface MikroTikConfig {
    address: string
    username: string
    password?: string
}
