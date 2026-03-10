import DataTable from '@/components/shared/DataTable'
import { AttackEvent } from '../_types'
import { ColumnDef } from '@tanstack/react-table'
import { format } from 'date-fns'
import Tag from '@/components/ui/Tag'
import Button from '@/components/ui/Button'
import { HiShieldCheck, HiDownload } from 'react-icons/hi'
import { blockIpAction } from '../_services/serverAction'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { useState, useEffect } from 'react'
import { getIpGeoInfo, downloadCSV } from '../_utils/enrichment'
import Tooltip from '@/components/ui/Tooltip'

interface ActiveAttacksTableProps {
    data: AttackEvent[]
    loading: boolean
    onRefresh: () => void
}

const formatIP = (ip: number): string => {
    return (
        (ip >>> 24) + '.' +
        ((ip >> 16) & 255) + '.' +
        ((ip >> 8) & 255) + '.' +
        (ip & 255)
    )
}

// Enriched IP Component with Tooltip
const IPWithGeo = ({ ip, className }: { ip: number, className?: string }) => {
    const ipStr = formatIP(ip)
    const [geo, setGeo] = useState<any>(null)

    useEffect(() => {
        getIpGeoInfo(ipStr).then(setGeo)
    }, [ipStr])

    return (
        <Tooltip title={geo ? `${geo.org} (${geo.asn}) - ${geo.country}` : 'Loading...'}>
            <span className={`font-mono cursor-help border-b border-dashed border-gray-300 ${className}`}>
                {ipStr} {geo && <span className="ml-1 text-[10px] text-gray-400">[{geo.countryCode}]</span>}
            </span>
        </Tooltip>
    )
}

const ActiveAttacksTable = ({ data = [], loading, onRefresh }: ActiveAttacksTableProps) => {

    const handleBlockIp = async (ip: number) => {
        const ipStr = formatIP(ip)
        const res = await blockIpAction(ipStr)
        if (res.status === 'success') {
            toast.push(<Notification title="Success" type="success">IP {ipStr} blocked successfully</Notification>)
            onRefresh()
        } else {
            toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
        }
    }

    const handleExport = () => {
        if (!data || !Array.isArray(data) || !data.length) return
        const exportData = data.filter(row => !!row).map(row => ({
            Time: format(new Date(row.Timestamp * 1000), 'yyyy-MM-dd HH:mm:ss'),
            AttackerIP: formatIP(row.SrcIP),
            TargetIP: formatIP(row.DstIP),
            Type: row.AttackType,
            PPS: row.PPS,
            Mbps: (row.BPS / 1024 / 1024).toFixed(2),
        }))
        downloadCSV(exportData, `active_attacks_${format(new Date(), 'yyyyMMdd_HHmmss')}.csv`)
    }

    const columns: ColumnDef<AttackEvent>[] = [
        {
            header: 'Time',
            accessorKey: 'Timestamp',
            cell: (props) => (
                <span className="text-xs text-gray-500 whitespace-nowrap">
                    {format(new Date(props.row.original.Timestamp * 1000), 'HH:mm:ss')}
                </span>
            )
        },
        {
            header: 'Attacker IP',
            accessorKey: 'SrcIP',
            cell: (props) => (
                <IPWithGeo ip={props.row.original.SrcIP} className="font-bold text-red-600" />
            )
        },
        {
            header: 'Target IP',
            accessorKey: 'DstIP',
            cell: (props) => (
                <IPWithGeo ip={props.row.original.DstIP} className="text-gray-600" />
            )
        },
        {
            header: 'Type',
            accessorKey: 'AttackType',
            cell: (props) => (
                <Tag className="bg-red-100 text-red-600 border-red-200 font-bold uppercase text-xs">
                    {props.row.original.AttackType}
                </Tag>
            )
        },
        {
            header: 'Intensity',
            accessorKey: 'PPS',
            cell: (props) => (
                <div className="flex flex-col text-xs">
                    <span className="font-semibold">{props.row.original.PPS.toLocaleString()} PPS</span>
                    <span className="text-gray-500">{(props.row.original.BPS / 1024 / 1024).toFixed(1)} Mbps</span>
                </div>
            )
        },
        {
            header: 'Action',
            id: 'action',
            cell: (props) => (
                <Button 
                    size="xs" 
                    variant="solid" 
                    color="red-600" 
                    icon={<HiShieldCheck />}
                    onClick={() => handleBlockIp(props.row.original.SrcIP)}
                >
                    Block
                </Button>
            )
        }
    ]

    if (!data || !Array.isArray(data)) return null

    return (
        <div className="flex flex-col gap-4">
             <div className="flex justify-end">
                <Button size="xs" icon={<HiDownload />} onClick={handleExport} disabled={data.length === 0}>
                    Export Logs
                </Button>
            </div>
            <DataTable
                columns={columns}
                data={data}
                loading={loading}
                pagingData={{
                    total: data.length,
                    pageIndex: 1,
                    pageSize: 10
                }}
            />
        </div>
    )
}

export default ActiveAttacksTable
