'use client'

import { useEffect, useState, useCallback } from 'react'
import Container from '@/components/shared/Container'
import StatsWidget from '../_components/StatsWidget'
import PipelineHealth from '../_components/PipelineHealth'
import TopTalkersChart from '../_components/TopTalkersChart'
import ActiveAttacksTable from '../_components/ActiveAttacksTable'
import { 
    getNetflowStats, 
    getPipelineDiagnostics, 
    getActiveAttacks,
    getTopSources,
    getTopDestinations,
    getTopPorts 
} from '../_services/serverAction'
import { 
    DashboardStats, 
    PipelineDiagnostics, 
    AttackEvent, 
    TopTalker 
} from '../_types'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const NetflowDashboardPage = () => {
    // Data States
    const [stats, setStats] = useState<DashboardStats | null>(null)
    const [diagnostics, setDiagnostics] = useState<PipelineDiagnostics | null>(null)
    const [attacks, setAttacks] = useState<AttackEvent[]>([])
    const [topSources, setTopSources] = useState<TopTalker[]>([])
    const [topDestinations, setTopDestinations] = useState<TopTalker[]>([])
    const [topPorts, setTopPorts] = useState<TopTalker[]>([])

    // Loading States
    const [loading, setLoading] = useState(true)

    const fetchAllData = useCallback(async () => {
        try {
            const [
                statsRes, 
                diagRes, 
                attacksRes,
                srcRes,
                dstRes,
                portRes
            ] = await Promise.all([
                getNetflowStats(),
                getPipelineDiagnostics(),
                getActiveAttacks(),
                getTopSources(),
                getTopDestinations(),
                getTopPorts()
            ])

            if (statsRes.status === 'success' && statsRes.data) setStats(statsRes.data)
            if (diagRes.status === 'success' && diagRes.data) setDiagnostics(diagRes.data)
            if (attacksRes.status === 'success' && attacksRes.data) setAttacks(attacksRes.data)
            if (srcRes.status === 'success' && srcRes.data) setTopSources(srcRes.data)
            if (dstRes.status === 'success' && dstRes.data) setTopDestinations(dstRes.data)
            if (portRes.status === 'success' && portRes.data) setTopPorts(portRes.data)

        } catch (error) {
            console.error('Failed to fetch dashboard data', error)
        } finally {
            setLoading(false)
        }
    }, [])

    useEffect(() => {
        fetchAllData()
        const interval = setInterval(fetchAllData, 5000) // Poll every 5s
        return () => clearInterval(interval)
    }, [fetchAllData])

    return (
        <Container>
            <div className="flex flex-col gap-6">
                <div className="flex justify-between items-center">
                    <div>
                        <h3 className="mb-1">Netflow Dashboard</h3>
                        <p className="text-gray-500 text-sm">Real-time Traffic & Threat Monitoring</p>
                    </div>
                    <div className="text-right text-xs text-gray-400">
                        Auto-refreshing every 5s
                    </div>
                </div>

                {/* Top Stats & Health */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    <div className="lg:col-span-2">
                        <StatsWidget data={stats} loading={loading} />
                    </div>
                    <div className="lg:col-span-1">
                        <PipelineHealth data={diagnostics} loading={loading} />
                    </div>
                </div>

                {/* Top Talkers Charts */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                    <TopTalkersChart 
                        title="Top Sources" 
                        data={topSources} 
                        color="#3b82f6" 
                    />
                    <TopTalkersChart 
                        title="Top Destinations" 
                        data={topDestinations} 
                        color="#10b981" 
                    />
                    <TopTalkersChart 
                        title="Top Ports" 
                        data={topPorts} 
                        color="#8b5cf6" 
                    />
                </div>

                {/* Active Attacks */}
                <div className="bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-6 shadow-sm">
                    <div className="flex justify-between items-center mb-4">
                        <h4 className="text-lg font-semibold text-red-600 flex items-center gap-2">
                            Active Attacks
                            {attacks.length > 0 && (
                                <span className="bg-red-100 text-red-600 text-xs px-2 py-1 rounded-full animate-pulse">
                                    {attacks.length} Detected
                                </span>
                            )}
                        </h4>
                    </div>
                    {attacks.length === 0 && !loading ? (
                        <div className="text-center py-8 text-gray-400 bg-gray-50 dark:bg-gray-800/50 rounded-lg border border-dashed border-gray-200 dark:border-gray-700">
                            No active attacks detected at the moment.
                        </div>
                    ) : (
                        <ActiveAttacksTable 
                            data={attacks} 
                            loading={loading} 
                            onRefresh={fetchAllData}
                        />
                    )}
                </div>
            </div>
        </Container>
    )
}

export default NetflowDashboardPage
