'use client'

import { useState, useEffect, useMemo } from 'react'
import Container from '@/components/shared/Container'
import AdaptiveCard from '@/components/shared/AdaptiveCard'
import DataTable from '@/components/shared/DataTable'
import { getIpDataset, type IpDatasetRow } from '../../_services/datasets'
import Tag from '@/components/ui/Tag'
import Badge from '@/components/ui/Badge'
import Select from '@/components/ui/Select'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import Tooltip from '@/components/ui/Tooltip'
import { HiDownload } from 'react-icons/hi'
import type { ColumnDef, OnSortParam } from '@/components/shared/DataTable'
import Link from 'next/link'

const IpDatasetPage = () => {
    const [loading, setLoading] = useState(true)
    const [data, setData] = useState<IpDatasetRow[]>([])
    const [total, setTotal] = useState(0)
    
    // Filters
    const [pageIndex, setPageIndex] = useState(1)
    const [pageSize, setPageSize] = useState(10)
    const [filterType, setFilterType] = useState<{ value: string; label: string } | null>(null)
    const [dateFilter, setDateFilter] = useState('')

    const fetchData = async () => {
        setLoading(true)
        const response = await getIpDataset({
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

    const columns: ColumnDef<IpDatasetRow>[] = useMemo(() => [
        {
            header: 'IP Address',
            accessorKey: 'ip',
            cell: (props) => {
                const row = props.row.original
                return (
                    <div className="flex items-center gap-2">
                        <Link href={`/dpi/analysis/ip?ip=${row.ip}`} className="font-mono text-indigo-600 hover:underline font-medium">
                            {row.ip}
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
            header: 'Roles',
            accessorKey: 'roles',
            cell: (props) => (
                <div className="flex gap-1">
                    {props.row.original.roles.map(role => (
                        <Tag key={role} className={role === 'src' ? 'bg-blue-100 text-blue-700' : 'bg-purple-100 text-purple-700'}>
                            {role === 'src' ? 'Source' : 'Dest'}
                        </Tag>
                    ))}
                </div>
            ),
        },
        {
            header: 'Queries',
            accessorKey: 'totalQueries',
            cell: (props) => props.row.original.totalQueries.toLocaleString(),
        },
        {
            header: 'Threats',
            accessorKey: 'threatCount',
            cell: (props) => {
                const count = props.row.original.threatCount
                return count > 0 ? (
                    <span className="text-red-600 font-bold">{count.toLocaleString()}</span>
                ) : (
                    <span className="text-gray-400">-</span>
                )
            },
        },
        {
            header: 'Categories',
            accessorKey: 'threatCategories',
            cell: (props) => (
                <div className="flex flex-wrap gap-1 max-w-xs">
                    {props.row.original.threatCategories.map(cat => (
                        <span key={cat} className="text-xs px-1.5 py-0.5 bg-red-50 text-red-600 rounded border border-red-100">
                            {cat}
                        </span>
                    ))}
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
        // Construct URL for download
        const params = new URLSearchParams()
        params.append('format', 'txt')
        params.append('all', 'true')
        if (filterType?.value) params.append('type', filterType.value)
        if (dateFilter) params.append('date', dateFilter)
        
        // This relies on the backend URL being accessible directly or via proxy
        // Since we use a service layer, we might need a direct link or fetch-and-download
        // For simplicity, let's open in new tab assuming relative path or full URL
        // But DpiResponse uses DPI_API_URL which might be internal/external.
        // Let's alert the user or try to fetch blob.
        // For now, simple open in new tab if possible, or just log.
        // Better: trigger a fetch download
        window.open(`http://localhost:3000/api/v1/dataset/ip?${params.toString()}`, '_blank')
    }

    return (
        <Container>
            <div className="flex flex-col gap-4">
                <div className="flex flex-col md:flex-row justify-between items-center gap-4">
                    <h3>IP Dataset</h3>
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
                                    { value: 'src', label: 'Source IPs' },
                                    { value: 'dst', label: 'Destination IPs' },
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

export default IpDatasetPage
