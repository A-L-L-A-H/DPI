'use client'

import { useState, useEffect } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import Button from '@/components/ui/Button'
import Dialog from '@/components/ui/Dialog'
import Switcher from '@/components/ui/Switcher'
import Tag from '@/components/ui/Tag'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { HiPlus, HiPencil, HiTrash } from 'react-icons/hi'
import { getWebhooks, createWebhook, updateWebhook, deleteWebhook, toggleWebhook, type WebhookRule } from '../../_services/webhooks'
import WebhookForm from './_components/WebhookForm'
import WebhookTest from './_components/WebhookTest'

const WebhooksPage = () => {
    const [loading, setLoading] = useState(true)
    const [webhooks, setWebhooks] = useState<WebhookRule[]>([])
    const [dialogOpen, setDialogOpen] = useState(false)
    const [editingWebhook, setEditingWebhook] = useState<Partial<WebhookRule> | undefined>(undefined)

    const fetchWebhooks = async () => {
        setLoading(true)
        const response = await getWebhooks()
        if (response.status === 'success' && response.data) {
            setWebhooks(response.data.webhooks)
        }
        setLoading(false)
    }

    useEffect(() => {
        fetchWebhooks()
    }, [])

    const handleCreate = () => {
        setEditingWebhook(undefined)
        setDialogOpen(true)
    }

    const handleEdit = (webhook: WebhookRule) => {
        setEditingWebhook(webhook)
        setDialogOpen(true)
    }

    const handleDelete = async (id: string) => {
        if (!confirm('Are you sure you want to delete this webhook?')) return
        const response = await deleteWebhook(id)
        if (response.status === 'success') {
            toast.push(<Notification title="Deleted" type="success">Webhook deleted</Notification>)
            fetchWebhooks()
        } else {
            toast.push(<Notification title="Error" type="danger">{response.message}</Notification>)
        }
    }

    const handleToggle = async (id: string, currentStatus: boolean) => {
        // Optimistic update
        setWebhooks(prev => prev.map(w => w.id === id ? { ...w, enabled: !currentStatus } : w))
        
        const response = await toggleWebhook(id, !currentStatus)
        if (response.status !== 'success') {
            // Revert on failure
            setWebhooks(prev => prev.map(w => w.id === id ? { ...w, enabled: currentStatus } : w))
            toast.push(<Notification title="Error" type="danger">{response.message}</Notification>)
        }
    }

    const handleSubmit = async (values: Partial<WebhookRule>) => {
        let response
        if (editingWebhook?.id) {
            response = await updateWebhook(editingWebhook.id, values)
        } else {
            response = await createWebhook(values)
        }

        if (response.status === 'success') {
            toast.push(<Notification title="Success" type="success">{editingWebhook?.id ? 'Updated' : 'Created'} successfully</Notification>)
            setDialogOpen(false)
            fetchWebhooks()
        } else {
            toast.push(<Notification title="Error" type="danger">{response.message}</Notification>)
        }
    }

    return (
        <Container>
            <div className="flex justify-between items-center mb-6">
                <h3>Webhook & Alerts</h3>
                <Button variant="solid" icon={<HiPlus />} onClick={handleCreate}>
                    Add Rule
                </Button>
            </div>

            <Loading loading={loading}>
                <div className="grid grid-cols-1 gap-4">
                    {webhooks.map(webhook => (
                        <AdaptiveCard key={webhook.id}>
                            <div className="flex flex-col md:flex-row justify-between gap-4">
                                <div className="flex-1">
                                    <div className="flex items-center gap-3 mb-2">
                                        <h5 className="font-bold text-indigo-600">{webhook.name}</h5>
                                        <Tag className={webhook.type === 'telegram' ? 'bg-blue-100 text-blue-700' : 'bg-green-100 text-green-700'}>
                                            {webhook.type}
                                        </Tag>
                                        {!webhook.enabled && <Tag className="bg-gray-100 text-gray-500">Disabled</Tag>}
                                    </div>
                                    <div className="text-sm text-gray-500 space-y-1">
                                        <div>Cooldown: {webhook.cooldownMs / 1000}s</div>
                                        {webhook.type === 'telegram' && (
                                            <div>Chat ID: {webhook.telegram?.chatId}</div>
                                        )}
                                        {webhook.type === 'url' && (
                                            <div className="truncate max-w-md">{webhook.url?.method} {webhook.url?.endpoint}</div>
                                        )}
                                        <div className="text-xs text-gray-400 mt-2">
                                            Last Fired: {webhook.lastFiredAt ? new Date(webhook.lastFiredAt).toLocaleString() : 'Never'}
                                        </div>
                                    </div>
                                </div>
                                <div className="flex flex-col md:items-end gap-3 min-w-[200px]">
                                    <div className="flex items-center gap-2">
                                        <span className="text-sm text-gray-500">Active</span>
                                        <Switcher 
                                            checked={webhook.enabled} 
                                            onChange={() => handleToggle(webhook.id, webhook.enabled)} 
                                        />
                                    </div>
                                    <WebhookTest webhookId={webhook.id} />
                                    <div className="flex gap-2 mt-2">
                                        <Button size="sm" icon={<HiPencil />} onClick={() => handleEdit(webhook)}>Edit</Button>
                                        <Button size="sm" variant="plain" className="text-red-500 hover:text-red-700" icon={<HiTrash />} onClick={() => handleDelete(webhook.id)}>Delete</Button>
                                    </div>
                                </div>
                            </div>
                        </AdaptiveCard>
                    ))}
                    {webhooks.length === 0 && !loading && (
                        <div className="text-center p-8 text-gray-500 bg-gray-50 rounded-lg border border-dashed border-gray-300">
                            No webhook rules found. Create one to receive alerts.
                        </div>
                    )}
                </div>
            </Loading>

            <Dialog
                isOpen={dialogOpen}
                onClose={() => setDialogOpen(false)}
                width={800}
            >
                <h4 className="mb-4">{editingWebhook ? 'Edit Webhook Rule' : 'New Webhook Rule'}</h4>
                <WebhookForm
                    initialData={editingWebhook}
                    onSubmit={handleSubmit}
                    onCancel={() => setDialogOpen(false)}
                />
            </Dialog>
        </Container>
    )
}

export default WebhooksPage
