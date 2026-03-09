export type BgpPeer = {
    id: string
    peerIp: string
    asn: string
    description: string
    status: 'established' | 'down' | 'active' | 'connect'
    uptime: string
    receivedPrefixes: number
}

export const bgpPeerData: BgpPeer[] = [
    {
        id: '1',
        peerIp: '192.168.1.1',
        asn: '65001',
        description: 'Upstream Provider A',
        status: 'established',
        uptime: '2d 4h 12m',
        receivedPrefixes: 850000,
    },
    {
        id: '2',
        peerIp: '10.0.0.5',
        asn: '65002',
        description: 'Direct Peering B',
        status: 'established',
        uptime: '15d 2h 30m',
        receivedPrefixes: 120,
    },
    {
        id: '3',
        peerIp: '172.16.20.1',
        asn: '65003',
        description: 'IXP Connection',
        status: 'down',
        uptime: '-',
        receivedPrefixes: 0,
    },
    {
        id: '4',
        peerIp: '192.168.100.2',
        asn: '65004',
        description: 'Customer C',
        status: 'active',
        uptime: '0d 0h 5m',
        receivedPrefixes: 0,
    },
    {
        id: '5',
        peerIp: '10.20.30.40',
        asn: '65005',
        description: 'Backup Link',
        status: 'established',
        uptime: '45d 10h 15m',
        receivedPrefixes: 5000,
    },
]
