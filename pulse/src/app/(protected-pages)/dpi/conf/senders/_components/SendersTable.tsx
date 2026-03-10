'use client'

import { useMemo, useEffect, useState } from 'react'
import DataTable from '@/components/shared/DataTable'
import Tag from '@/components/ui/Tag'
import Switcher from '@/components/ui/Switcher'
import Button from '@/components/ui/Button'
import { HiPencil, HiTrash } from 'react-icons/hi2'
import type { ColumnDef } from '@/components/shared/DataTable'
import { getSenderHosts, toggleSenderPermit, deleteSenderHost, type SenderHost } from '../../../_services/config'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import SenderEditDialog from './SenderEditDialog'

const SendersTable = () => {
    const [data, setData] = useState<SenderHost[]>([])
    const [loading, setLoading] = useState(true)
    const [editSender, setEditSender] = useState<SenderHost | null>(null)
    const [dialogOpen, setDialogOpen] = useState(false)

    const fetchData = async () => {
        setLoading(true)
        const response = await getSenderHosts()
        if (response.status === 'success' && response.data) {
            setData(response.data.senders)
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to fetch senders'}
                </Notification>
            )
        }
        setLoading(false)
    }

    useEffect(() => {
        fetchData()
    }, [])

    const handleTogglePermit = async (senderIP: string, currentPermit: boolean) => {
        const response = await toggleSenderPermit(senderIP, !currentPermit)
        if (response.status === 'success') {
            toast.push(
                <Notification title="Success" type="success">
                    Sender permission updated
                </Notification>
            )
            fetchData()
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to update permission'}
                </Notification>
            )
        }
    }

    const handleDelete = async (senderIP: string) => {
        if (!confirm('Are you sure you want to delete this sender mapping?')) return

        const response = await deleteSenderHost(senderIP)
        if (response.status === 'success') {
            toast.push(
                <Notification title="Success" type="success">
                    Sender mapping deleted
                </Notification>
            )
            fetchData()
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to delete sender'}
                </Notification>
            )
        }
    }

    const handleEdit = (sender: SenderHost) => {
        setEditSender(sender)
        setDialogOpen(true)
    }

    const handleDialogClose = (refresh?: boolean) => {
        setDialogOpen(false)
        setEditSender(null)
        if (refresh) {
            fetchData()
        }
    }

    const columns: ColumnDef<SenderHost>[] = useMemo(
        () => [
            {
                header: 'Sender IP',
                accessorKey: 'senderIP',
                cell: (props) => {
                    return <span className="font-semibold">{props.row.original.senderIP}</span>
                }
            },
            {
                header: 'Hostname',
                accessorKey: 'hostname',
            },
            {
                header: 'Status',
                accessorKey: 'permit',
                cell: (props) => {
                    const permit = props.row.original.permit
                    return (
                        <div className="flex items-center gap-2">
                            <Switcher 
                                checked={permit}
                                onChange={() => handleTogglePermit(props.row.original.senderIP, permit)}
                            />
                            <span className={permit ? 'text-emerald-600' : 'text-red-600'}>
                                {permit ? 'Allowed' : 'Blocked'}
                            </span>
                        </div>
                    )
                },
            },
            {
                header: 'Online',
                accessorKey: 'isOnline',
                cell: (props) => {
                    return props.row.original.isOnline ? (
                        <Tag className="bg-emerald-100 text-emerald-600">Online</Tag>
                    ) : (
                        <Tag className="bg-gray-100 text-gray-500">Offline</Tag>
                    )
                }
            },
            {
                header: 'Description',
                accessorKey: 'description',
                cell: (props) => <span>{props.row.original.description || '-'}</span>
            },
            {
                header: 'Action',
                id: 'action',
                cell: (props) => {
                    return (
                        <div className="flex gap-2">
                            <Button 
                                size="sm" 
                                variant="plain" 
                                icon={<HiPencil />}
                                onClick={() => handleEdit(props.row.original)}
                            />
                            <Button 
                                size="sm" 
                                variant="plain" 
                                icon={<HiTrash />}
                                className="text-red-600 hover:text-red-700"
                                onClick={() => handleDelete(props.row.original.senderIP)}
                            />
                        </div>
                    )
                }
            }
        ],
        []
    )

    return (
        <>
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
            <SenderEditDialog 
                isOpen={dialogOpen}
                onClose={handleDialogClose}
                sender={editSender}
            />
        </>
    )
}

export default SendersTable
