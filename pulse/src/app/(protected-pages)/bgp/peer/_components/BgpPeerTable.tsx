'use client'

import { useMemo, useEffect, useState } from 'react'
import DataTable from '@/components/shared/DataTable'
import Tag from '@/components/ui/Tag'
import type { ColumnDef } from '@/components/shared/DataTable'
import { getBgpPeersServerAction } from '../_services/serverAction'
import type { BgpPeer } from '../_types'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const statusColor: Record<string, string> = {
    ESTABLISHED: 'bg-emerald-200 dark:bg-emerald-200 text-gray-900 dark:text-gray-900',
    ACTIVE: 'bg-blue-200 dark:bg-blue-200 text-gray-900 dark:text-gray-900',
    CONNECT: 'bg-amber-200 dark:bg-amber-200 text-gray-900 dark:text-gray-900',
    DOWN: 'bg-red-200 dark:bg-red-200 text-gray-900 dark:text-gray-900',
}

const BgpPeerTable = () => {
    const [data, setData] = useState<BgpPeer[]>([])
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            try {
                const response = await getBgpPeersServerAction()
                if (response.status === 'success' && response.data) {
                    setData(response.data)
                } else {
                    toast.push(
                        <Notification title="Error" type="danger">
                            {response.message || 'Failed to fetch BGP peers'}
                        </Notification>
                    )
                }
            } catch (error) {
                toast.push(
                    <Notification title="Error" type="danger">
                        Failed to fetch BGP peers
                    </Notification>
                )
            } finally {
                setLoading(false)
            }
        }

        fetchData()
    }, [])

    const columns: ColumnDef<BgpPeer>[] = useMemo(
        () => [
            {
                header: 'Peer IP',
                accessorKey: 'address',
                cell: (props) => {
                    return <span className="font-semibold">{props.row.original.address}</span>
                }
            },
            {
                header: 'Router ID',
                accessorKey: 'stats.router_id',
                cell: (props) => {
                    return <span>{props.row.original.stats?.router_id || '-'}</span>
                }
            },
            {
                header: 'ASN',
                accessorKey: 'asn',
            },
            {
                header: 'Tenant',
                accessorKey: 'tenant_name',
            },
            {
                header: 'Status',
                accessorKey: 'session_state',
                cell: (props) => {
                    const status = props.row.original.session_state
                    return (
                        <Tag className={statusColor[status] || 'bg-gray-200'}>
                            <span className="capitalize">{status}</span>
                        </Tag>
                    )
                },
            },
            {
                header: 'Connected',
                accessorKey: 'connected',
                cell: (props) => {
                    const connected = props.row.original.connected
                    return (
                         <Tag className={connected ? 'bg-emerald-100 text-emerald-600' : 'bg-red-100 text-red-600'}>
                            {connected ? 'Yes' : 'No'}
                        </Tag>
                    )
                }
            },
            {
                header: 'Uptime',
                accessorKey: 'stats.uptime',
                cell: (props) => {
                     return <span>{props.row.original.stats?.uptime || '-'}</span>
                }
            },
             {
                header: 'Advertised',
                accessorKey: 'stats.advertised',
                cell: (props) => {
                    return <span>{props.row.original.stats?.advertised ?? 0}</span>
                }
            },
            {
                header: 'Received',
                accessorKey: 'stats.received',
                cell: (props) => {
                    return <span>{props.row.original.stats?.received ?? 0}</span>
                }
            },
        ],
        []
    )

    return (
        <DataTable
            columns={columns}
            data={data}
            loading={loading}
            pagingData={{
                total: data.length,
                pageIndex: 1,
                pageSize: 10,
            }}
        />
    )
}

export default BgpPeerTable
