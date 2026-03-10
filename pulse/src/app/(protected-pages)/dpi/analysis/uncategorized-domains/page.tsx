'use client'

import { useState, useEffect, useMemo } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import DataTable from '@/components/shared/DataTable'
import Loading from '@/components/shared/Loading'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { getCategoryDomains, type CategoryDomainsResponse } from '../../_services/analysis'
import Link from 'next/link'
import type { ColumnDef } from '@/components/shared/DataTable'

const UncategorizedDomainsPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<CategoryDomainsResponse | null>(null)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            // Use 'Unknown' category to find uncategorized domains
            const response = await getCategoryDomains('Unknown')
            if (response.status === 'success' && response.data) {
                setData(response.data)
            } else {
                toast.push(
                    <Notification title="Error" type="danger">
                        {response.message || 'Failed to fetch uncategorized domains'}
                    </Notification>
                )
            }
            setLoading(false)
        }
        fetchData()
    }, [])

    const columns: ColumnDef<any>[] = useMemo(() => [
        {
            header: 'Domain',
            accessorKey: 'domain',
            cell: (props) => (
                <Link href={`/dpi/analysis/domain?domain=${props.row.original.domain}`} className="font-mono text-indigo-600 hover:underline">
                    {props.row.original.domain}
                </Link>
            ),
        },
        {
            header: 'App',
            accessorKey: 'app',
            cell: (props) => props.row.original.app || <span className="text-gray-400 italic">Unknown</span>,
        },
        {
            header: 'Count',
            accessorKey: 'count',
            cell: (props) => props.row.original.count.toLocaleString(),
        },
    ], [])

    // Sort by count desc
    const domains = useMemo(() => {
        return [...(data?.domains || [])].sort((a, b) => b.count - a.count)
    }, [data])

    return (
        <Container>
            <AdaptiveCard>
                <div className="flex flex-col gap-6">
                    <div className="flex items-center justify-between">
                        <h3>Uncategorized Domains</h3>
                        <div className="text-gray-500">
                            Total: <span className="font-bold text-gray-900 dark:text-gray-100">{data?.totalDomains || 0}</span>
                        </div>
                    </div>

                    <div className="text-sm text-gray-500 bg-yellow-50 dark:bg-yellow-900/20 p-4 rounded-lg border border-yellow-100 dark:border-yellow-900/30">
                        <p>These domains have been detected in traffic but do not match any known application or category pattern in <code>fingerprints.js</code>. Analyzing and adding these to fingerprints will improve classification coverage.</p>
                    </div>

                    <DataTable
                        columns={columns}
                        data={domains}
                        loading={loading}
                        pagingData={{
                            total: domains.length,
                            pageIndex: 1,
                            pageSize: 100, 
                        }}
                    />
                </div>
            </AdaptiveCard>
        </Container>
    )
}

export default UncategorizedDomainsPage
