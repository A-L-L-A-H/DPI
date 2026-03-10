'use client'

import { useState } from 'react'
import Button from '@/components/ui/Button'
import Select from '@/components/ui/Select'
import { testWebhook } from '../../../_services/webhooks'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const EVENT_OPTIONS = [
    { value: 'threat', label: 'Threat Detected' },
    { value: 'new_sender', label: 'New Sender' },
    { value: 'high_qpm', label: 'High QPM' },
]

type WebhookTestProps = {
    webhookId: string
}

const WebhookTest = ({ webhookId }: WebhookTestProps) => {
    const [event, setEvent] = useState(EVENT_OPTIONS[0])
    const [loading, setLoading] = useState(false)

    const handleTest = async () => {
        setLoading(true)
        const response = await testWebhook(webhookId, event.value)
        setLoading(false)

        if (response.status === 'success') {
            toast.push(
                <Notification title="Success" type="success">
                    {response.data?.message || 'Test alert sent successfully'}
                </Notification>
            )
        } else {
            toast.push(
                <Notification title="Test Failed" type="danger">
                    {response.message}
                </Notification>
            )
        }
    }

    return (
        <div className="flex items-end gap-2">
            <div className="w-48">
                <label className="block text-xs font-semibold text-gray-500 mb-1">Test Event</label>
                <Select
                    size="sm"
                    options={EVENT_OPTIONS}
                    value={event}
                    onChange={(option: any) => setEvent(option)}
                />
            </div>
            <Button size="sm" onClick={handleTest} loading={loading}>
                Send Test
            </Button>
        </div>
    )
}

export default WebhookTest
