'use client'

import { useMemo, useEffect, useState, useCallback } from 'react'
import DataTable from '@/components/shared/DataTable'
import Tag from '@/components/ui/Tag'
import Button from '@/components/ui/Button'
import { HiPlus, HiEye } from 'react-icons/hi'
import type { ColumnDef } from '@/components/shared/DataTable'
import { getBgpPeersServerAction } from '../_services/serverAction'
import type { BgpPeer } from '../_types'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import PeerDialog from './PeerDialog'
import ConfigDialog from './ConfigDialog'
import PeerDetails from './PeerDetails'

const statusColor: Record<string, string> = {
    ESTABLISHED: 'bg-emerald-200 dark:bg-emerald-200 text-gray-900 dark:text-gray-900',
    ACTIVE: 'bg-blue-200 dark:bg-blue-200 text-gray-900 dark:text-gray-900',
    CONNECT: 'bg-amber-200 dark:bg-amber-200 text-gray-900 dark:text-gray-900',
    DOWN: 'bg-red-200 dark:bg-red-200 text-gray-900 dark:text-gray-900',
}

const BgpPeerTable = () => {
    const [data, setData] = useState<BgpPeer[]>([])
    const [loading, setLoading] = useState(true)

    // Dialog States
    const [isPeerDialogOpen, setIsPeerDialogOpen] = useState(false)
    const [isConfigDialogOpen, setIsConfigDialogOpen] = useState(false)
    const [isDetailsOpen, setIsDetailsOpen] = useState(false)
    const [selectedPeer, setSelectedPeer] = useState<BgpPeer | null>(null)
    const [editPeer, setEditPeer] = useState<BgpPeer | null>(null)

    const fetchData = useCallback(async () => {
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
    }, [])

    useEffect(() => {
        fetchData()
        const interval = setInterval(fetchData, 10000)
        return () => clearInterval(interval)
    }, [fetchData])

    const handleAddPeer = () => {
        setEditPeer(null)
        setIsPeerDialogOpen(true)
    }

    const handleEditPeer = (peer: BgpPeer) => {
        setEditPeer(peer)
        setIsDetailsOpen(false) // Close details if open
        setIsPeerDialogOpen(true)
    }

    const handleViewDetails = (peer: BgpPeer) => {
        setSelectedPeer(peer)
        setIsDetailsOpen(true)
    }

    const handleSuccess = (newPeer?: { address: string; asn: number }) => {
        fetchData()
        if (newPeer) {
            // If new peer added, show config dialog
            setSelectedPeer({ ...newPeer } as BgpPeer) // minimal info for config
            setIsConfigDialogOpen(true)
        }
    }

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
                header: 'Uptime',
                accessorKey: 'stats.uptime',
                cell: (props) => {
                     return <span>{props.row.original.stats?.uptime || '-'}</span>
                }
            },
            {
                header: 'Action',
                id: 'action',
                cell: (props) => (
                    <Button 
                        size="xs" 
                        variant="plain" 
                        icon={<HiEye />} 
                        onClick={() => handleViewDetails(props.row.original)}
                    />
                )
            }
        ],
        []
    )

    return (
        <>
            <div className="flex justify-end mb-4">
                <Button 
                    variant="solid" 
                    icon={<HiPlus />} 
                    onClick={handleAddPeer}
                >
                    Add Neighbor
                </Button>
            </div>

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

            <PeerDialog 
                isOpen={isPeerDialogOpen}
                onClose={() => setIsPeerDialogOpen(false)}
                onSuccess={handleSuccess}
                editData={editPeer}
            />

            <ConfigDialog 
                isOpen={isConfigDialogOpen}
                onClose={() => setIsConfigDialogOpen(false)}
                peer={selectedPeer}
            />

            <PeerDetails 
                isOpen={isDetailsOpen}
                onClose={() => setIsDetailsOpen(false)}
                peer={selectedPeer}
                onEdit={handleEditPeer}
                onDeleteSuccess={fetchData}
            />
        </>
    )
}

export default BgpPeerTable
