'use client'

import { useState, useEffect, useCallback } from 'react'
import Container from '@/components/shared/Container'
import Button from '@/components/ui/Button'
import { HiPlus, HiCog } from 'react-icons/hi'
import RtbhStatsWidget from './_components/RtbhStats'
import { ThreatHistoryChart, CompositionChart } from './_components/Charts'
import LiveLogsWidget from './_components/LiveLogsWidget'
import ActiveRoutesTable from './_components/ActiveRoutesTable'
import ManualBlackholeDialog from './_components/ManualBlackholeDialog'
import SettingsDialog from './_components/SettingsDialog'
import { 
    getRtbhStatsServerAction, 
    getRtbhLogsServerAction, 
    getRtbhRoutesServerAction 
} from './_services/serverAction'
import { RtbhStats, RtbhLog, RtbhRoute } from './_types'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const BgpRtbhPage = () => {
    // State
    const [stats, setStats] = useState<RtbhStats | null>(null)
    const [logs, setLogs] = useState<RtbhLog[]>([])
    const [routes, setRoutes] = useState<RtbhRoute[]>([])
    
    const [loadingStats, setLoadingStats] = useState(true)
    const [loadingLogs, setLoadingLogs] = useState(true)
    const [loadingRoutes, setLoadingRoutes] = useState(true)

    const [isManualBlockOpen, setIsManualBlockOpen] = useState(false)
    const [isSettingsOpen, setIsSettingsOpen] = useState(false)

    // Fetch Data
    const fetchAllData = useCallback(async () => {
        setLoadingStats(true)
        setLoadingLogs(true)
        setLoadingRoutes(true)

        try {
            const [statsRes, logsRes, routesRes] = await Promise.all([
                getRtbhStatsServerAction(),
                getRtbhLogsServerAction(),
                getRtbhRoutesServerAction()
            ])

            if (statsRes.status === 'success' && statsRes.data) setStats(statsRes.data)
            if (logsRes.status === 'success' && logsRes.data) setLogs(logsRes.data)
            if (routesRes.status === 'success' && routesRes.data) setRoutes(routesRes.data.routes)

        } catch (error) {
            console.error('Failed to fetch RTBH data', error)
            toast.push(<Notification title="Error" type="danger">Failed to refresh data</Notification>)
        } finally {
            setLoadingStats(false)
            setLoadingLogs(false)
            setLoadingRoutes(false)
        }
    }, [])

    // Initial Load & Polling
    useEffect(() => {
        fetchAllData()
        const interval = setInterval(fetchAllData, 10000) // Poll every 10s
        return () => clearInterval(interval)
    }, [fetchAllData])

    return (
        <Container>
            <div className="flex flex-col gap-6">
                {/* Header */}
                <div className="flex flex-col md:flex-row justify-between items-center gap-4">
                    <div>
                        <h3 className="mb-1">RTBH Command Center</h3>
                        <p className="text-gray-500 text-sm">Real-time Blackhole Mitigation Dashboard</p>
                    </div>
                    <div className="flex gap-3">
                        <Button
                            variant="default"
                            icon={<HiCog />}
                            onClick={() => setIsSettingsOpen(true)}
                        >
                            Config
                        </Button>
                        <Button 
                            variant="solid" 
                            color="red-600" 
                            icon={<HiPlus />}
                            onClick={() => setIsManualBlockOpen(true)}
                            className="bg-red-600 hover:bg-red-700 text-white shadow-lg shadow-red-500/30"
                        >
                            Block IP
                        </Button>
                    </div>
                </div>

                {/* Stats */}
                <RtbhStatsWidget data={stats} loading={loadingStats} />

                {/* Analytics Section */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    <div className="lg:col-span-2">
                         <ThreatHistoryChart currentStats={stats} />
                    </div>
                    <div className="lg:col-span-1 flex flex-col gap-6">
                        <CompositionChart currentStats={stats} />
                        <LiveLogsWidget logs={logs} loading={loadingLogs} />
                    </div>
                </div>

                {/* Routes Table */}
                <div className="bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-6 shadow-sm">
                    <div className="flex justify-between items-center mb-4">
                        <h4 className="text-lg font-semibold">Active Routes</h4>
                        <span className="text-xs text-gray-400">Showing {routes.length} routes</span>
                    </div>
                    <ActiveRoutesTable 
                        data={routes} 
                        loading={loadingRoutes} 
                        onRefresh={fetchAllData}
                    />
                </div>

                {/* Dialogs */}
                <ManualBlackholeDialog 
                    isOpen={isManualBlockOpen} 
                    onClose={() => setIsManualBlockOpen(false)}
                    onSuccess={fetchAllData}
                />
                
                <SettingsDialog
                    isOpen={isSettingsOpen}
                    onClose={() => setIsSettingsOpen(false)}
                />
            </div>
        </Container>
    )
}

export default BgpRtbhPage
