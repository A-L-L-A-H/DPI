'use client'

import { useState, useEffect } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { getBlocklistSources, type BlocklistSummary } from '../../_services/threats'
import Tag from '@/components/ui/Tag'

const BlocklistSourcesPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<BlocklistSummary | null>(null)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            const response = await getBlocklistSources()
            if (response.status === 'success' && response.data) {
                setData(response.data.summary)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch blocklist sources'}
                    </Notification>
                )
            }
            setLoading(false)
        }
        fetchData()
    }, [])

    const categories = data ? Object.entries(data).sort((a, b) => {
        const totalA = (a[1].ips?.length || 0) + (a[1].cidrs?.length || 0)
        const totalB = (b[1].ips?.length || 0) + (b[1].cidrs?.length || 0)
        return totalB - totalA
    }) : []

    const totalIPs = categories.reduce((acc, [, val]) => acc + (val.ips?.length || 0), 0)
    const totalCIDRs = categories.reduce((acc, [, val]) => acc + (val.cidrs?.length || 0), 0)

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-6">
                    <div className="flex justify-between items-center">
                        <h3>IP Blocklist Sources</h3>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg border border-red-100 dark:border-red-900/30">
                            <div className="text-red-800 dark:text-red-200 text-sm font-medium mb-1">Total Blocked IPs</div>
                            <div className="text-2xl font-bold text-red-600 dark:text-red-400">{totalIPs.toLocaleString()}</div>
                        </div>
                        <div className="p-4 bg-orange-50 dark:bg-orange-900/20 rounded-lg border border-orange-100 dark:border-orange-900/30">
                            <div className="text-orange-800 dark:text-orange-200 text-sm font-medium mb-1">Total Blocked CIDRs</div>
                            <div className="text-2xl font-bold text-orange-600 dark:text-orange-400">{totalCIDRs.toLocaleString()}</div>
                        </div>
                    </div>

                    <Loading loading={loading}>
                        <div className="overflow-x-auto">
                            <table className="w-full">
                                <thead>
                                    <tr className="text-left text-gray-500 border-b dark:border-gray-700">
                                        <th className="pb-3 pl-4">Category</th>
                                        <th className="pb-3">Source URLs</th>
                                        <th className="pb-3 text-right">IPs</th>
                                        <th className="pb-3 text-right pr-4">CIDRs</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {categories.map(([category, info]) => (
                                        <tr key={category} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50 dark:border-gray-700">
                                            <td className="py-3 pl-4 align-top">
                                                <div className="font-bold text-gray-900 dark:text-gray-100 mb-1">{category}</div>
                                                <div className="text-xs text-gray-500">
                                                    Updated: {info.lastUpdated ? new Date(info.lastUpdated).toLocaleString() : 'Never'}
                                                </div>
                                            </td>
                                            <td className="py-3 align-top">
                                                <div className="flex flex-col gap-1">
                                                    {info.sources?.map((url, idx) => (
                                                        <a 
                                                            key={idx}
                                                            href={url}
                                                            target="_blank"
                                                            rel="noopener noreferrer"
                                                            className="text-xs text-blue-600 hover:underline truncate max-w-md block"
                                                            title={url}
                                                        >
                                                            {url}
                                                        </a>
                                                    ))}
                                                    {(!info.sources || info.sources.length === 0) && (
                                                        <span className="text-xs text-gray-400 italic">No external sources</span>
                                                    )}
                                                </div>
                                            </td>
                                            <td className="py-3 text-right font-mono font-medium align-top">
                                                {(info.ips?.length || 0).toLocaleString()}
                                            </td>
                                            <td className="py-3 text-right pr-4 font-mono font-medium align-top">
                                                {(info.cidrs?.length || 0).toLocaleString()}
                                            </td>
                                        </tr>
                                    ))}
                                    {categories.length === 0 && !loading && (
                                        <tr>
                                            <td colSpan={4} className="py-8 text-center text-gray-500">
                                                No blocklists loaded.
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

export default BlocklistSourcesPage
