'use client'

import { useState, useEffect, useMemo } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import DataTable from '@/components/shared/DataTable'
import { getCategoryDomains, type CategoryDomainsResponse } from '../../../_services/analysis'
import { useParams, useSearchParams } from 'next/navigation'
import Link from 'next/link'
import Button from '@/components/ui/Button'
import { HiArrowLeft } from 'react-icons/hi'
import type { ColumnDef } from '@/components/shared/DataTable'

const CategoryDomainsPage = () => {
    const params = useParams()
    const searchParams = useSearchParams()
    const category = decodeURIComponent(params.category as string)
    const senderIP = searchParams.get('senderIP') || undefined

    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<CategoryDomainsResponse | null>(null)

    useEffect(() => {
        const fetchData = async () => {
            setLoading(true)
            const response = await getCategoryDomains(category, senderIP)
            if (response.status === 'success' && response.data) {
                setData(response.data)
            }
            setLoading(false)
        }
        if (category) fetchData()
    }, [category, senderIP])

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
            cell: (props) => props.row.original.app || '-',
        },
        {
            header: 'Count',
            accessorKey: 'count',
            cell: (props) => props.row.original.count.toLocaleString(),
        },
    ], [])

    return (
        <Container>
            <div className="flex items-center gap-4 mb-6">
                <Button 
                    icon={<HiArrowLeft />} 
                    size="sm" 
                    variant="plain" 
                    onClick={() => window.history.back()}
                />
                <div className="flex flex-col">
                    <h3>Category: {category}</h3>
                    {senderIP && <span className="text-sm text-gray-500">Filtered by Sender: {senderIP}</span>}
                </div>
            </div>

            <AdaptiveCard>
                <DataTable
                    columns={columns}
                    data={data?.domains || []}
                    loading={loading}
                    pagingData={{
                        total: data?.domains.length || 0,
                        pageIndex: 1,
                        pageSize: 100, // Client-side pagination for now as API returns all
                    }}
                />
            </AdaptiveCard>
        </Container>
    )
}

export default CategoryDomainsPage
