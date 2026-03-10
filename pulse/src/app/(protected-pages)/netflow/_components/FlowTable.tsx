import { useMemo, useState, useEffect } from 'react'
import DataTable from '@/components/shared/DataTable'
import { FlowRecord } from '../_types'
import { ColumnDef } from '@tanstack/react-table'
import { format } from 'date-fns'
import Input from '@/components/ui/Input'
import { HiSearch, HiDownload } from 'react-icons/hi'
import Select from '@/components/ui/Select'
import { getIpGeoInfo, downloadCSV } from '../_utils/enrichment'
import Tooltip from '@/components/ui/Tooltip'
import Button from '@/components/ui/Button'

interface FlowTableProps {
    data: FlowRecord[]
    loading: boolean
}

const PROTOCOLS: Record<number, string> = {
    1: 'ICMP',
    6: 'TCP',
    17: 'UDP',
    50: 'ESP',
    51: 'AH',
}

// Helper: Convert uint32 IP to string (192.168.x.x)
const formatIP = (ip: number): string => {
    return (
        (ip >>> 24) + '.' +
        ((ip >> 16) & 255) + '.' +
        ((ip >> 8) & 255) + '.' +
        (ip & 255)
    )
}

// Enriched IP Component with Tooltip
const IPWithGeo = ({ ip }: { ip: number }) => {
    const ipStr = formatIP(ip)
    const [geo, setGeo] = useState<any>(null)

    useEffect(() => {
        getIpGeoInfo(ipStr).then(setGeo)
    }, [ipStr])

    return (
        <Tooltip title={geo ? `${geo.org} (${geo.asn}) - ${geo.country}` : 'Loading...'}>
            <span className="font-mono font-medium cursor-help border-b border-dashed border-gray-300">
                {ipStr} {geo && <span className="ml-1 text-[10px] text-gray-400">[{geo.countryCode}]</span>}
            </span>
        </Tooltip>
    )
}

const FlowTable = ({ data = [], loading }: FlowTableProps) => {
    const [search, setSearch] = useState('')
    const [protocolFilter, setProtocolFilter] = useState<number | null>(null)
    
    // Pagination State
    const [pageIndex, setPageIndex] = useState(1)
    const [pageSize, setPageSize] = useState(10)

    const filteredData = useMemo(() => {
        if (!data || !Array.isArray(data)) return []
        let result = data

        if (search) {
            const lowerSearch = search.toLowerCase()
            result = result.filter(item => {
                if (!item) return false
                const srcIP = formatIP(item.SrcIP)
                const dstIP = formatIP(item.DstIP)
                return srcIP.includes(lowerSearch) || dstIP.includes(lowerSearch)
            })
        }

        if (protocolFilter !== null) {
            result = result.filter(item => item && item.Protocol === protocolFilter)
        }

        return result
    }, [data, search, protocolFilter])

    const paginatedData = useMemo(() => {
        if (!filteredData || !Array.isArray(filteredData)) return []
        const start = (pageIndex - 1) * pageSize
        return filteredData.slice(start, start + pageSize)
    }, [filteredData, pageIndex, pageSize])

    const handleExport = () => {
        const exportData = filteredData.map(row => ({
            Time: format(new Date(row.Timestamp * 1000), 'yyyy-MM-dd HH:mm:ss'),
            Source: formatIP(row.SrcIP),
            Destination: formatIP(row.DstIP),
            Protocol: PROTOCOLS[row.Protocol] || row.Protocol,
            Packets: row.Packets,
            Bytes: row.Bytes,
            SrcPort: row.SrcPort,
            DstPort: row.DstPort
        }))
        downloadCSV(exportData, `netflow_export_${format(new Date(), 'yyyyMMdd_HHmmss')}.csv`)
    }

    const columns: ColumnDef<FlowRecord>[] = useMemo(() => [
        {
            header: 'Timestamp',
            accessorKey: 'Timestamp',
            cell: (props) => (
                <span className="text-xs text-gray-500 whitespace-nowrap">
                    {format(new Date(props.row.original.Timestamp * 1000), 'HH:mm:ss.SSS')}
                </span>
            )
        },
        {
            header: 'Source',
            accessorKey: 'SrcIP',
            cell: (props) => (
                <div className="flex flex-col text-xs">
                    <div className="text-blue-600">
                        <IPWithGeo ip={props.row.original.SrcIP} />
                    </div>
                    <span className="text-gray-400">Port: {props.row.original.SrcPort}</span>
                </div>
            )
        },
        {
            header: 'Destination',
            accessorKey: 'DstIP',
            cell: (props) => (
                <div className="flex flex-col text-xs">
                    <div className="text-purple-600">
                        <IPWithGeo ip={props.row.original.DstIP} />
                    </div>
                    <span className="text-gray-400">Port: {props.row.original.DstPort}</span>
                </div>
            )
        },
        {
            header: 'Proto',
            accessorKey: 'Protocol',
            cell: (props) => (
                <span className="font-semibold text-xs">
                    {PROTOCOLS[props.row.original.Protocol] || props.row.original.Protocol}
                </span>
            )
        },
        {
            header: 'Traffic',
            accessorKey: 'Bytes',
            cell: (props) => (
                <div className="flex flex-col text-xs">
                    <span className="font-semibold">{(props.row.original.Bytes / 1024).toFixed(1)} KB</span>
                    <span className="text-gray-500">{props.row.original.Packets} pkts</span>
                </div>
            )
        },
        {
            header: 'TCP Flags',
            accessorKey: 'TCPFlags',
            cell: (props) => {
                const flags = props.row.original.TCPFlags
                if (flags === 0) return <span className="text-gray-300">-</span>
                
                const flagNames = []
                if (flags & 0x02) flagNames.push('SYN')
                if (flags & 0x10) flagNames.push('ACK')
                if (flags & 0x01) flagNames.push('FIN')
                if (flags & 0x04) flagNames.push('RST')
                if (flags & 0x08) flagNames.push('PSH')
                if (flags & 0x20) flagNames.push('URG')

                return <span className="text-xs font-mono">{flagNames.join(', ')}</span>
            }
        },
    ], [])

    const protocolOptions = [
        { value: null, label: 'All Protocols' },
        { value: 6, label: 'TCP' },
        { value: 17, label: 'UDP' },
        { value: 1, label: 'ICMP' },
    ]

    const handlePaginationChange = (page: number) => {
        setPageIndex(page)
    }

    const handleSelectChange = (value: number) => {
        setPageSize(value)
        setPageIndex(1)
    }

    return (
        <div className="flex flex-col gap-4">
            <div className="flex flex-col md:flex-row justify-between gap-4">
                <div className="flex gap-4 w-full md:w-auto">
                    <div className="w-full md:w-64">
                        <Input 
                            placeholder="Search IP..." 
                            prefix={<HiSearch className="text-lg" />}
                            value={search}
                            onChange={(e) => {
                                setSearch(e.target.value)
                                setPageIndex(1) 
                            }}
                            size="sm"
                        />
                    </div>
                    <div className="w-full md:w-48">
                        <Select
                            options={protocolOptions}
                            value={protocolOptions.find(opt => opt.value === protocolFilter)}
                            onChange={(option) => {
                                setProtocolFilter(option?.value as number | null)
                                setPageIndex(1)
                            }}
                            size="sm"
                            placeholder="Protocol"
                        />
                    </div>
                </div>
                <Button size="sm" icon={<HiDownload />} onClick={handleExport}>
                    Export CSV
                </Button>
            </div>

            <DataTable
                columns={columns}
                data={paginatedData}
                loading={loading}
                pagingData={{
                    total: filteredData.length,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                }}
                onPaginationChange={handlePaginationChange}
                onSelectChange={handleSelectChange}
            />
        </div>
    )
}

export default FlowTable
