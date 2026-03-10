'use client'

import { useState, useEffect } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { getUnmappedAsns, type UnmappedAsn } from '../../_services/analysis'

const UnmappedAsnsPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<UnmappedAsn[]>([])
    const [total, setTotal] = useState(0)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            const response = await getUnmappedAsns()
            if (response.status === 'success' && response.data) {
                setData(response.data.unmappedASNs)
                setTotal(response.data.totalUnmapped)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch unmapped ASNs'}
                    </Notification>
                )
            }
            setLoading(false)
        }
        fetchData()
    }, [])

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-6">
                    <div className="flex items-center justify-between">
                        <h3>Unmapped ASNs</h3>
                        <div className="text-gray-500">
                            Total: <span className="font-bold text-gray-900 dark:text-gray-100">{total}</span>
                        </div>
                    </div>

                    <div className="text-sm text-gray-500 bg-blue-50 dark:bg-blue-900/20 p-4 rounded-lg border border-blue-100 dark:border-blue-900/30">
                        <p>These ASNs have been detected in traffic but are not yet mapped to a specific organization or type in the system fingerprints. Adding them to fingerprints.js will improve analysis accuracy.</p>
                    </div>

                    <Loading loading={loading}>
                        <div className="overflow-x-auto">
                            <table className="w-full">
                                <thead>
                                    <tr className="text-left text-gray-500 border-b dark:border-gray-700">
                                        <th className="pb-3 pl-4">ASN</th>
                                        <th className="pb-3">Organization (from GeoIP)</th>
                                        <th className="pb-3 text-right pr-4">Traffic Count</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {data.map((item) => (
                                        <tr key={item.asn} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50 dark:border-gray-700">
                                            <td className="py-3 pl-4 font-mono font-medium text-indigo-600">
                                                AS{item.asn}
                                            </td>
                                            <td className="py-3">
                                                {item.org || <span className="text-gray-400 italic">Unknown</span>}
                                            </td>
                                            <td className="py-3 text-right pr-4 font-medium">
                                                {item.count.toLocaleString()}
                                            </td>
                                        </tr>
                                    ))}
                                    {data.length === 0 && !loading && (
                                        <tr>
                                            <td colSpan={3} className="py-8 text-center text-gray-500">
                                                No unmapped ASNs found. All detected ASNs are properly mapped.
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

export default UnmappedAsnsPage
