'use client'

import Button from '@/components/ui/Button'
import Dialog from '@/components/ui/Dialog'
import { HiClipboardCopy, HiCheckCircle } from 'react-icons/hi'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

interface ConfigDialogProps {
    isOpen: boolean
    onClose: () => void
    peer: { address: string; asn: number } | null
}

const ConfigDialog = ({ isOpen, onClose, peer }: ConfigDialogProps) => {
    if (!peer) return null

    // Default values for config generation
    const localAs = 65001 // Should come from system config
    const serverIp = 'SERVER_IP' // Should come from system config

    const generatedConfig = `/routing bgp connection add name="GoBGP-RTBH" remote.address=${serverIp} .as=${localAs} local.role=ebgp as=${peer.asn} router-id=${peer.address} input.filter=RTBH-IN connect=yes listen=yes`

    const handleCopy = () => {
        navigator.clipboard.writeText(generatedConfig)
        toast.push(<Notification title="Copied" type="success">Configuration copied to clipboard</Notification>)
    }

    return (
        <Dialog isOpen={isOpen} onClose={onClose} width={600}>
            <div className="text-center mb-6">
                <div className="mx-auto flex items-center justify-center h-12 w-12 rounded-full bg-green-100 text-green-600 mb-4">
                    <HiCheckCircle className="text-3xl" />
                </div>
                <h3 className="text-lg font-bold text-gray-900 dark:text-white">Peer Added Successfully</h3>
                <p className="text-sm text-gray-500">Run this command on your MikroTik router to establish the connection.</p>
            </div>

            <div className="relative mb-6">
                <pre className="bg-gray-900 text-gray-300 p-4 rounded-lg text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                    {generatedConfig}
                </pre>
                <Button 
                    size="xs" 
                    className="absolute top-2 right-2" 
                    icon={<HiClipboardCopy />} 
                    onClick={handleCopy}
                >
                    Copy
                </Button>
            </div>

            <Button block variant="solid" onClick={onClose}>
                Done
            </Button>
        </Dialog>
    )
}

export default ConfigDialog
