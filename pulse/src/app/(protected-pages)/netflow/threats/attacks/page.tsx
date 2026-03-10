'use client'

import { useState, useEffect, useCallback } from 'react'
import Container from '@/components/shared/Container'
import ActiveAttacksTable from '../../_components/ActiveAttacksTable'
import { getActiveAttacks, blockIpAction, getBatchBlockScript } from '../../_services/serverAction'
import { AttackEvent } from '../../_types'
import Button from '@/components/ui/Button'
import { HiRefresh, HiShieldCheck, HiClipboardCopy } from 'react-icons/hi'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import Dialog from '@/components/ui/Dialog'

const ActiveAttacksPage = () => {
    const [attacks, setAttacks] = useState<AttackEvent[]>([])
    const [loading, setLoading] = useState(true)
    const [scriptDialog, setScriptDialog] = useState(false)
    const [batchScript, setBatchScript] = useState('')

    const fetchAttacks = useCallback(async () => {
        setLoading(true)
        const res = await getActiveAttacks()
        if (res.status === 'success' && res.data) {
            setAttacks(res.data)
        }
        setLoading(false)
    }, [])

    useEffect(() => {
        fetchAttacks()
        const interval = setInterval(fetchAttacks, 5000)
        return () => clearInterval(interval)
    }, [fetchAttacks])

    const handleGenerateBatchScript = async () => {
        const res = await getBatchBlockScript()
        if (res.status === 'success' && res.data) {
            setBatchScript(res.data.script)
            setScriptDialog(true)
        } else {
            toast.push(<Notification title="Error" type="danger">Failed to generate script</Notification>)
        }
    }

    const copyToClipboard = () => {
        navigator.clipboard.writeText(batchScript)
        toast.push(<Notification title="Copied" type="success">Script copied to clipboard</Notification>)
        setScriptDialog(false)
    }

    return (
        <Container>
            <div className="flex flex-col gap-6">
                <div className="flex flex-col md:flex-row justify-between items-center gap-4">
                    <div>
                        <h3 className="mb-1 text-red-600">Active Threat Monitor</h3>
                        <p className="text-gray-500 text-sm">Real-time detection of DDoS and anomalies.</p>
                    </div>
                    <div className="flex gap-2">
                        <Button 
                            icon={<HiShieldCheck />} 
                            onClick={handleGenerateBatchScript}
                            disabled={attacks.length === 0}
                        >
                            Generate Block Script
                        </Button>
                        <Button 
                            icon={<HiRefresh />} 
                            onClick={fetchAttacks} 
                            loading={loading}
                        >
                            Refresh
                        </Button>
                    </div>
                </div>

                <div className="bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-6 shadow-sm">
                    {attacks.length === 0 && !loading ? (
                         <div className="text-center py-12">
                            <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-green-100 text-green-600 mb-4">
                                <HiShieldCheck className="text-4xl" />
                            </div>
                            <h3 className="text-gray-900 dark:text-white mb-2">System Secure</h3>
                            <p className="text-gray-500">No active attacks detected at this moment.</p>
                        </div>
                    ) : (
                        <ActiveAttacksTable 
                            data={attacks} 
                            loading={loading} 
                            onRefresh={fetchAttacks}
                        />
                    )}
                </div>

                <Dialog
                    isOpen={scriptDialog}
                    onClose={() => setScriptDialog(false)}
                    width={600}
                >
                    <h5 className="mb-4">Batch Mitigation Script (MikroTik)</h5>
                    <div className="relative">
                        <pre className="bg-gray-900 text-gray-300 p-4 rounded-lg text-xs font-mono overflow-x-auto whitespace-pre-wrap max-h-[300px] overflow-y-auto">
                            {batchScript}
                        </pre>
                        <Button 
                            size="xs" 
                            className="absolute top-2 right-2" 
                            icon={<HiClipboardCopy />} 
                            onClick={copyToClipboard}
                        >
                            Copy
                        </Button>
                    </div>
                    <div className="mt-4 flex justify-end">
                        <Button onClick={() => setScriptDialog(false)}>Close</Button>
                    </div>
                </Dialog>
            </div>
        </Container>
    )
}

export default ActiveAttacksPage
