'use client'

import { useState, useEffect } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import Tag from '@/components/ui/Tag'
import { getDomainThreats, type DomainThreatSummary } from '../../_services/threats'

const ThreatFeedsPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<DomainThreatSummary | null>(null)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            const response = await getDomainThreats()
            if (response.status === 'success' && response.data) {
                setData(response.data.summary)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch threat feeds'}
                    </Notification>
                )
            }
            setLoading(false)
        }
        fetchData()
    }, [])

    // Extract categories excluding _meta
    const categories = data ? Object.entries(data).filter(([key]) => key !== '_meta') : []

    // Sort by domain count descending
    categories.sort((a, b) => (b[1]?.domains || 0) - (a[1]?.domains || 0))

    const totalDomains = categories.reduce((acc, [, val]) => acc + (val?.domains || 0), 0)

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-6">
                    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
                        <h3>Domain Threat Feeds</h3>
                        <div className="text-sm text-gray-500">
                            Last Updated: <span className="font-medium text-gray-900 dark:text-gray-100">
                                {data?._meta?.lastReloadAt ? new Date(data._meta.lastReloadAt).toLocaleString() : 'Never'}
                            </span>
                        </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg border border-red-100 dark:border-red-900/30">
                            <div className="text-red-800 dark:text-red-200 text-sm font-medium mb-1">Total Malicious Domains</div>
                            <div className="text-2xl font-bold text-red-600 dark:text-red-400">{totalDomains.toLocaleString()}</div>
                        </div>
                        <div className="p-4 bg-indigo-50 dark:bg-indigo-900/20 rounded-lg border border-indigo-100 dark:border-indigo-900/30">
                            <div className="text-indigo-800 dark:text-indigo-200 text-sm font-medium mb-1">Active Feeds</div>
                            <div className="text-2xl font-bold text-indigo-600 dark:text-indigo-400">{categories.length}</div>
                        </div>
                    </div>

                    <Loading loading={loading}>
                        <div className="overflow-x-auto">
                            <table className="w-full">
                                <thead>
                                    <tr className="text-left text-gray-500 border-b dark:border-gray-700">
                                        <th className="pb-3 pl-4">Feed Category</th>
                                        <th className="pb-3">Source URL</th>
                                        <th className="pb-3 text-right pr-4">Domains Loaded</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {categories.map(([category, info]: [string, any]) => (
                                        <tr key={category} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50 dark:border-gray-700">
                                            <td className="py-3 pl-4">
                                                <div className="font-bold text-gray-900 dark:text-gray-100">{category}</div>
                                            </td>
                                            <td className="py-3">
                                                {info.url ? (
                                                    <a 
                                                        href={info.url} 
                                                        target="_blank" 
                                                        rel="noopener noreferrer"
                                                        className="text-sm text-blue-600 hover:underline truncate max-w-md block"
                                                        title={info.url}
                                                    >
                                                        {info.url}
                                                    </a>
                                                ) : (
                                                    <span className="text-xs text-gray-400 italic">Internal / Manual</span>
                                                )}
                                            </td>
                                            <td className="py-3 text-right pr-4 font-mono font-medium">
                                                {info.domains?.toLocaleString() || 0}
                                            </td>
                                        </tr>
                                    ))}
                                    {categories.length === 0 && !loading && (
                                        <tr>
                                            <td colSpan={3} className="py-8 text-center text-gray-500">
                                                No threat feeds loaded.
                                            </td>
                                        </tr>
                                    )}
                                </tbody>
                            </table>
                        </div>
                    </Loading>
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default ThreatFeedsPage
