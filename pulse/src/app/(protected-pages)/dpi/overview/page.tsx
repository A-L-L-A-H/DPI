'use client'

import { useEffect, useState } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { getDpiStats, type DpiStats } from '../_services'
import Link from 'next/link'
import DpiCharts from './_components/DpiCharts'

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
                                value={stats.overview.totalQueries || 0}
                                color="text-indigo-600"
                            />
                            <StatisticCard 
                                title="Total Threats" 
                                value={stats.overview.totalThreatsAllTime || stats.overview.totalThreats || 0}
                                color="text-red-600"
                            />
                            <StatisticCard 
                                title="Threatened Queries" 
                                value={stats.overview.totalThreatenedQueriesAllTime || stats.overview.totalThreatenedQueries || 0}
                                color="text-orange-600"
                            />
                        </div>

                        <DpiCharts 
                            queryData={stats.queryTimeSeries}
                            threatData={stats.threatTimeSeries}
                            categoryData={stats.categoryTimeSeries}
                        />
                        
                        <AdaptiveCard>
                            <h4 className="mb-4">Live Senders</h4>
                            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                                {stats.senders?.list?.map((sender) => (
                                    <Link key={sender.senderIP} href={`/dpi/logs/${sender.senderIP}`}>
                                        <div className="p-4 border rounded-lg hover:shadow-md transition-shadow cursor-pointer h-full">
                                            <div className="flex justify-between items-start mb-2">
                                                <div className="font-bold text-lg text-indigo-600 truncate pr-2">{sender.hostname || sender.senderIP}</div>
                                                {sender.isActive && (
                                                    <span className="px-2 py-0.5 text-xs bg-green-100 text-green-800 rounded-full whitespace-nowrap">
                                                        Live
                                                    </span>
                                                )}
                                            </div>
                                            <div className="text-sm text-gray-500 mb-2">{sender.senderIP}</div>
                                            <div className="text-sm text-gray-600 dark:text-gray-400 space-y-1">
                                                <div className="flex justify-between">
                                                    <span>Queries:</span>
                                                    <span className="font-medium">{sender.totalQueries.toLocaleString()}</span>
                                                </div>
                                                <div className="flex justify-between">
                                                    <span>Threats:</span>
                                                    <span className="font-medium text-red-500">{sender.threatCount.toLocaleString()}</span>
                                                </div>
                                                <div className="flex justify-between">
                                                    <span>Last Seen:</span>
                                                    <span className="font-medium">{new Date(sender.lastSeen).toLocaleTimeString()}</span>
                                                </div>
                                            </div>
                                        </div>
                                    </Link>
                                ))}
                                {(!stats.senders?.list || stats.senders.list.length === 0) && (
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
