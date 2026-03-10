'use client'

import { useState, useEffect, useMemo } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import DataTable from '@/components/shared/DataTable'
import { getDomainDataset, type DomainDatasetRow } from '../../_services/datasets'
import Tag from '@/components/ui/Tag'
import Badge from '@/components/ui/Badge'
import Select from '@/components/ui/Select'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import Tooltip from '@/components/ui/Tooltip'
import { HiDownload } from 'react-icons/hi'
import type { ColumnDef } from '@/components/shared/DataTable'
import Link from 'next/link'

const DomainDatasetPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<DomainDatasetRow[]>([])
    const [total, setTotal] = useState(0)
    
    // Filters
    const [pageIndex, setPageIndex] = useState(1)
    const [pageSize, setPageSize] = useState(10)
    const [filterType, setFilterType] = useState<{ value: string; label: string } | null>(null)
    const [dateFilter, setDateFilter] = useState('')

    const fetchData = async () => {
        setLoading(true)
        const response = await getDomainDataset({
            page: pageIndex,
            limit: pageSize,
            type: filterType?.value,
            date: dateFilter || undefined,
        })
        
        if (response.status === 'success' && response.data) {
            setData(response.data.data)
            setTotal(response.data.pagination.total)
        }
        setLoading(false)
    }

    useEffect(() => {
        fetchData()
    }, [pageIndex, pageSize, filterType, dateFilter])

    const columns: ColumnDef<DomainDatasetRow>[] = useMemo(() => [
        {
            header: 'Domain',
            accessorKey: 'domain',
            cell: (props) => {
                const row = props.row.original
                return (
                    <div className="flex items-center gap-2">
                        <Link href={`/dpi/analysis/domain?domain=${row.domain}`} className="font-mono text-indigo-600 hover:underline font-medium break-all">
                            {row.domain}
                        </Link>
                        {row.isMalicious && (
                            <Tooltip title="Malicious Activity Detected">
                                <Badge className="bg-red-500" />
                            </Tooltip>
                        )}
                    </div>
                )
            },
        },
        {
            header: 'Category',
            accessorKey: 'category',
            cell: (props) => props.row.original.category || <span className="text-gray-400 italic">Uncategorized</span>,
        },
        {
            header: 'App',
            accessorKey: 'app',
            cell: (props) => props.row.original.app || '-',
        },
        {
            header: 'Queries',
            accessorKey: 'totalQueries',
            cell: (props) => props.row.original.totalQueries.toLocaleString(),
        },
        {
            header: 'Threats',
            accessorKey: 'threatCategories',
            cell: (props) => (
                <div className="flex flex-wrap gap-1 max-w-xs">
                    {props.row.original.threatCategories.map(cat => (
                        <span key={cat} className="text-xs px-1.5 py-0.5 bg-red-50 text-red-600 rounded border border-red-100">
                            {cat}
                        </span>
                    ))}
                    {props.row.original.threatCategories.length === 0 && <span className="text-gray-400">-</span>}
                </div>
            ),
        },
        {
            header: 'Last Seen',
            accessorKey: 'lastSeen',
            cell: (props) => {
                const date = props.row.original.lastSeen
                return date ? new Date(date).toLocaleString() : '-'
            },
        },
    ], [])

    const handleDownloadTxt = () => {
        const params = new URLSearchParams()
        params.append('format', 'txt')
        params.append('all', 'true')
        if (filterType?.value) params.append('type', filterType.value)
        if (dateFilter) params.append('date', dateFilter)
        
        window.open(`http://localhost:3000/api/v1/dataset/domain?${params.toString()}`, '_blank')
    }

    return (
        <Container>
            <div className="flex flex-col gap-4">
                <div className="flex flex-col md:flex-row justify-between items-center gap-4">
                    <h3>Domain Dataset</h3>
                    <div className="flex gap-2">
                        <Button size="sm" icon={<HiDownload />} onClick={handleDownloadTxt}>
                            Export TXT
                        </Button>
                    </div>
                </div>

                <AdaptiveCard>
                    <div className="flex flex-col md:flex-row gap-4 mb-6">
                        <div className="w-full md:w-64">
                            <label className="mb-1 block text-sm font-medium text-gray-700">Filter Type</label>
                            <Select
                                isClearable
                                placeholder="All Types"
                                options={[
                                    { value: 'malicious', label: 'Malicious Only' },
                                    { value: 'clean', label: 'Clean Only' },
                                    { value: 'Threats', label: 'Threats' },
                                    { value: 'Suspicious', label: 'Suspicious' },
                                    { value: 'Adult', label: 'Adult Content' },
                                    { value: 'Social Media', label: 'Social Media' },
                                    { value: 'Advertising', label: 'Ads & Tracking' },
                                ]}
                                value={filterType}
                                onChange={(val: any) => {
                                    setFilterType(val)
                                    setPageIndex(1)
                                }}
                            />
                        </div>
                        <div className="w-full md:w-48">
                            <label className="mb-1 block text-sm font-medium text-gray-700">Date (YYYY-MM-DD)</label>
                            <Input 
                                placeholder="e.g. 2024-03-10" 
                                value={dateFilter}
                                onChange={(e) => {
                                    setDateFilter(e.target.value)
                                    setPageIndex(1)
                                }}
                            />
                        </div>
                    </div>

                    <DataTable
                        columns={columns}
                        data={data}
                        loading={loading}
                        pagingData={{
                            total,
                            pageIndex,
                            pageSize,
                        }}
                        onPaginationChange={setPageIndex}
                        onSelectChange={setPageSize}
                    />
                </AdaptiveCard>
            </div>
        </Container>
    )
}

export default DomainDatasetPage
