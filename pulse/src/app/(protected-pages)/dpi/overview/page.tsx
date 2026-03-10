'use client'

import { useEffect, useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { getDpiStats, type DpiStats } from '../_services'

const StatisticCard = ({ title, value, color }: { title: string, value: number, color: string }) => {
    return (
        <AdaptiveCard>
            <div className="flex flex-col gap-2">
                <span className="text-gray-500 font-medium">{title}</span>
                <span className={`text-2xl font-bold ${color}`}>
                    {value ? value.toLocaleString() : 0}
                </span>
            </div>
        </AdaptiveCard>
    )
}

const DpiOverviewPage = () => {
    const [stats, setStats] = useState<DpiStats | null>(null)
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        const fetchStats = async () => {
            setLoading(true)
            const response = await getDpiStats()
            if (response.status === 'success' && response.data) {
                setStats(response.data)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch DPI stats'}
                    </Notification>
                )
            }
            setLoading(false)
        }

        fetchStats()
    }, [])

    return (
        <Container>
            <h3 className="mb-4">DPI Overview</h3>
            
            <Loading loading={loading}>
                {stats && (
                    <>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                            <StatisticCard 
                                title="Total Queries" 
                                value={stats.globalCounters?.totalQueriesAllTime || 0}
                                color="text-indigo-600"
                            />
                            <StatisticCard 
                                title="Total Threats" 
                                value={stats.globalCounters?.totalThreatsAllTime || 0}
                                color="text-red-600"
                            />
                            <StatisticCard 
                                title="Threatened Queries" 
                                value={stats.globalCounters?.totalThreatenedQueriesAllTime || 0}
                                color="text-orange-600"
                            />
                        </div>
                        
                        <AdaptiveCard>
                            <h4 className="mb-4">Live Senders</h4>
                            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                                {Object.entries(stats.summaryMap || {}).map(([ip, data]: [string, any]) => (
                                    <div key={ip} className="p-4 border rounded-lg hover:shadow-md transition-shadow">
                                        <div className="font-bold text-lg mb-2 text-indigo-600">{ip}</div>
                                        <div className="text-sm text-gray-600 dark:text-gray-400">
                                            <div>Total Queries: <span className="font-medium">{data.total?.toLocaleString() || 0}</span></div>
                                            <div>Last Seen: <span className="font-medium">{new Date(data.lastSeen).toLocaleString()}</span></div>
                                        </div>
                                    </div>
                                ))}
                                {Object.keys(stats.summaryMap || {}).length === 0 && (
                                    <div className="col-span-full text-center text-gray-500 py-4">
                                        No active senders found.
                                    </div>
                                )}
                            </div>
                        </AdaptiveCard>
                    </>
                )}
            </Loading>
        </Container>
    )
}

export default DpiOverviewPage
