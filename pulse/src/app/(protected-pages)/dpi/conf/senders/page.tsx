'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Button from '@/components/ui/Button'
import { HiPlus } from 'react-icons/hi2'
import SendersTable from './_components/SendersTable'
import SenderEditDialog from './_components/SenderEditDialog'

const DpiSendersPage = () => {
    const [dialogOpen, setDialogOpen] = useState(false)

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-4">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>Sender Configuration</h3>
                        <Button 
                            variant="solid" 
                            icon={<HiPlus />}
                            onClick={() => setDialogOpen(true)}
                        >
                            Add Sender
                        </Button>
                    </div>
                    <div className="text-gray-500 mb-2">
                        Manage syslog senders (devices) allowed to send traffic logs to the DPI system.
                    </div>
                    <SendersTable />
                </div>
            </AdaptiveCard>
            <SenderEditDialog 
                isOpen={dialogOpen} 
                onClose={(refresh) => {
                    setDialogOpen(false)
                    if (refresh) {
                        // Ideally we would trigger a refresh in the table, 
                        // but for now a simple close is fine or we can lift state up if needed
                        window.location.reload() 
                    }
                }} 
                sender={null} 
            />
        </Container>
    )
}

export default DpiSendersPage
