'use client'

import { useState, useEffect, useCallback } from 'react'
import Container from '@/components/shared/Container'
import FlowTable from '../../_components/FlowTable'
import { getRecentFlows } from '../../_services/serverAction'
import { FlowRecord } from '../../_types'
import Button from '@/components/ui/Button'
import { HiRefresh } from 'react-icons/hi'

const FlowExplorerPage = () => {
    const [flows, setFlows] = useState<FlowRecord[]>([])
    const [loading, setLoading] = useState(true)

    const fetchFlows = useCallback(async () => {
        setLoading(true)
        const res = await getRecentFlows(100) // Fetch last 100 flows
        if (res.status === 'success' && res.data) {
            setFlows(res.data.flows || [])
        }
        setLoading(false)
    }, [])

    useEffect(() => {
        fetchFlows()
        const interval = setInterval(fetchFlows, 5000)
        return () => clearInterval(interval)
    }, [fetchFlows])

    return (
        <Container>
            <div className="flex flex-col gap-6">
                <div className="flex justify-between items-center">
                    <div>
                        <h3 className="mb-1">Flow Explorer</h3>
                        <p className="text-gray-500 text-sm">Real-time analysis of raw network flows.</p>
                    </div>
                    <Button 
                        size="sm" 
                        icon={<HiRefresh />} 
                        onClick={fetchFlows}
                        loading={loading}
                    >
                        Refresh
                    </Button>
                </div>

                <div className="bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-6 shadow-sm">
                    <FlowTable data={flows} loading={loading} />
                </div>
            </div>
        </Container>
    )
}

export default FlowExplorerPage
