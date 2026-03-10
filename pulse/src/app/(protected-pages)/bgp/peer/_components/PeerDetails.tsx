'use client'

import { useState } from 'react'
import Button from '@/components/ui/Button'
import Drawer from '@/components/ui/Drawer'
import Tag from '@/components/ui/Tag'
import { BgpPeer } from '../_types'
import { HiX, HiPencil, HiTrash } from 'react-icons/hi'
import { deleteBgpPeerServerAction } from '../_services/serverAction'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

interface PeerDetailsProps {
    isOpen: boolean
    onClose: () => void
    peer: BgpPeer | null
    onEdit: (peer: BgpPeer) => void
    onDeleteSuccess: () => void
}

const PeerDetails = ({ isOpen, onClose, peer, onEdit, onDeleteSuccess }: PeerDetailsProps) => {
    const [loading, setLoading] = useState(false)

    if (!peer) return null

    const handleDelete = async () => {
        if (!confirm(`Are you sure you want to delete peer ${peer.address}?`)) return
        
        setLoading(true)
        try {
            const res = await deleteBgpPeerServerAction(peer.address)
            if (res.status === 'success') {
                toast.push(<Notification title="Success" type="success">Peer deleted successfully</Notification>)
                onDeleteSuccess()
                onClose()
            } else {
                toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
            }
        } catch (error) {
            toast.push(<Notification title="Error" type="danger">Failed to delete peer</Notification>)
        } finally {
            setLoading(false)
        }
    }

    return (
        <Drawer
            title="Neighbor Details"
            isOpen={isOpen}
            onClose={onClose}
            width={400}
            footer={
                <div className="flex w-full justify-between items-center">
                    <Button 
                        variant="plain" 
                        color="red-600" 
                        icon={<HiTrash />}
                        onClick={handleDelete}
                        loading={loading}
                        className="text-red-600 hover:text-red-700"
                    >
                        Delete Peer
                    </Button>
                    <Button 
                        variant="solid" 
                        icon={<HiPencil />}
                        onClick={() => onEdit(peer)}
                    >
                        Edit Peer
                    </Button>
                </div>
            }
        >
            <div className="flex flex-col gap-6">
                {/* Header Info */}
                <div className="bg-gray-50 dark:bg-gray-800 p-4 rounded-lg">
                    <div className="flex justify-between items-start mb-2">
                        <div>
                            <h4 className="text-lg font-bold">{peer.address}</h4>
                            <p className="text-gray-500 text-sm font-mono">AS{peer.asn}</p>
                        </div>
                        <Tag className={peer.connected ? 'bg-green-100 text-green-700' : 'bg-red-100 text-red-700'}>
                            {peer.connected ? 'Connected' : 'Disconnected'}
                        </Tag>
                    </div>
                    {peer.tenant_name && (
                        <p className="text-sm text-gray-600 dark:text-gray-400 mt-2">
                            {peer.tenant_name}
                        </p>
                    )}
                </div>

                {/* Stats Grid */}
                <div>
                    <h6 className="mb-3 uppercase text-xs text-gray-500 font-semibold tracking-wider">Session Statistics</h6>
                    <div className="grid grid-cols-2 gap-4">
                        <div className="p-3 border border-gray-100 dark:border-gray-700 rounded-lg">
                            <span className="text-xs text-gray-500 block mb-1">State</span>
                            <span className={`font-medium ${peer.session_state === 'ESTABLISHED' ? 'text-green-600' : 'text-amber-600'}`}>
                                {peer.session_state}
                            </span>
                        </div>
                        <div className="p-3 border border-gray-100 dark:border-gray-700 rounded-lg">
                            <span className="text-xs text-gray-500 block mb-1">Uptime</span>
                            <span className="font-mono text-sm">{peer.stats?.uptime || '-'}</span>
                        </div>
                        <div className="p-3 border border-gray-100 dark:border-gray-700 rounded-lg">
                            <span className="text-xs text-gray-500 block mb-1">Advertised Routes</span>
                            <span className="font-bold text-blue-600">{peer.stats?.advertised || 0}</span>
                        </div>
                        <div className="p-3 border border-gray-100 dark:border-gray-700 rounded-lg">
                            <span className="text-xs text-gray-500 block mb-1">Received Routes</span>
                            <span className="font-bold text-green-600">{peer.stats?.received || 0}</span>
                        </div>
                    </div>
                </div>

                {/* Additional Info */}
                <div>
                    <h6 className="mb-3 uppercase text-xs text-gray-500 font-semibold tracking-wider">Configuration</h6>
                    <div className="space-y-3">
                        <div className="flex justify-between text-sm py-2 border-b border-gray-100 dark:border-gray-700">
                            <span className="text-gray-500">Router ID</span>
                            <span className="font-mono">{peer.stats?.router_id || '-'}</span>
                        </div>
                        <div className="flex justify-between text-sm py-2 border-b border-gray-100 dark:border-gray-700">
                            <span className="text-gray-500">Route Types</span>
                            <div className="flex gap-1">
                                {peer.route_types?.map(t => (
                                    <Tag key={t} className="bg-gray-100 border border-gray-200">{t}</Tag>
                                ))}
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </Drawer>
    )
}

export default PeerDetails
