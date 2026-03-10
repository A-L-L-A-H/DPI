'use client'

import { useMemo, useState } from 'react'
import DataTable from '@/components/shared/DataTable'
import { RtbhRoute } from '../_types'
import { deleteRtbhRouteServerAction } from '../_services/serverAction'
import Tag from '@/components/ui/Tag'
import Button from '@/components/ui/Button'
import { HiTrash, HiSearch } from 'react-icons/hi'
import Input from '@/components/ui/Input'
import Select from '@/components/ui/Select'
import { ColumnDef } from '@tanstack/react-table'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import { formatDistanceToNow } from 'date-fns'

interface ActiveRoutesTableProps {
    data: RtbhRoute[]
    loading: boolean
    onRefresh: () => void
}

const ActiveRoutesTable = ({ data, loading, onRefresh }: ActiveRoutesTableProps) => {
    const [searchQuery, setSearchQuery] = useState('')
    const [filterSource, setFilterSource] = useState<'all' | 'dynamic' | 'static'>('all')
    const [pageIndex, setPageIndex] = useState(1)
    const pageSize = 10

    const filteredData = useMemo(() => {
        let filtered = data

        if (filterSource !== 'all') {
            filtered = filtered.filter(route => route.source === filterSource)
        }

        if (searchQuery) {
            const query = searchQuery.toLowerCase()
            filtered = filtered.filter(route => 
                route.prefix.toLowerCase().includes(query)
            )
        }

        return filtered
    }, [data, filterSource, searchQuery])

    const paginatedData = useMemo(() => {
        const start = (pageIndex - 1) * pageSize
        return filteredData.slice(start, start + pageSize)
    }, [filteredData, pageIndex])

    const handleDelete = async (prefix: string) => {
        if (!confirm(`Are you sure you want to remove route ${prefix}?`)) return
        
        const res = await deleteRtbhRouteServerAction(prefix)
        if (res.status === 'success') {
            toast.push(<Notification title="Success" type="success">Route removed</Notification>)
            onRefresh()
        } else {
            toast.push(<Notification title="Error" type="danger">{res.message}</Notification>)
        }
    }

    const columns: ColumnDef<RtbhRoute>[] = useMemo(() => [
        {
            header: 'Prefix',
            accessorKey: 'prefix',
            cell: (props) => <span className="font-mono font-medium">{props.row.original.prefix}</span>
        },
        {
            header: 'Source',
            accessorKey: 'source',
            cell: (props) => {
                const source = props.row.original.source
                const isDynamic = source === 'dynamic'
                return (
                    <Tag className={isDynamic ? 'bg-amber-100 text-amber-700 border-amber-200' : 'bg-gray-100 text-gray-700'}>
                        {isDynamic ? 'Dynamic Threat' : 'Static / API'}
                    </Tag>
                )
            }
        },
        {
            header: 'Expires In',
            accessorKey: 'expires_at',
            cell: (props) => {
                const expiresAt = props.row.original.expires_at
                if (!expiresAt) return <span className="text-gray-400">-</span>
                
                try {
                    return (
                        <div className="flex flex-col">
                            <span className="font-medium text-gray-700 dark:text-gray-300">
                                {formatDistanceToNow(new Date(expiresAt), { addSuffix: true })}
                            </span>
                            <span className="text-xs text-gray-400">
                                {new Date(expiresAt).toLocaleTimeString()}
                            </span>
                        </div>
                    )
                } catch (e) {
                    return <span>Invalid Date</span>
                }
            }
        },
        {
            header: 'Action',
            id: 'action',
            cell: (props) => (
                <Button 
                    size="xs" 
                    variant="plain" 
                    icon={<HiTrash />} 
                    className="text-red-500 hover:text-red-700"
                    onClick={() => handleDelete(props.row.original.prefix)}
                />
            )
        }
    ], [])

    const handlePaginationChange = (page: number) => {
        setPageIndex(page)
    }

    return (
        <div className="flex flex-col gap-4">
            <div className="flex flex-col md:flex-row justify-between items-center gap-4">
                <div className="flex items-center gap-2 w-full md:w-auto">
                    <Input 
                        placeholder="Search prefix..." 
                        prefix={<HiSearch className="text-lg" />}
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                    />
                </div>
                <div className="flex gap-2">
                    <Button 
                        size="sm"
                        variant={filterSource === 'all' ? 'solid' : 'default'}
                        onClick={() => setFilterSource('all')}
                    >
                        All
                    </Button>
                    <Button 
                        size="sm"
                        variant={filterSource === 'dynamic' ? 'solid' : 'default'}
                        onClick={() => setFilterSource('dynamic')}
                        className={filterSource === 'dynamic' ? 'bg-amber-500 hover:bg-amber-600' : ''}
                    >
                        Dynamic
                    </Button>
                    <Button 
                        size="sm"
                        variant={filterSource === 'static' ? 'solid' : 'default'}
                        onClick={() => setFilterSource('static')}
                    >
                        Static
                    </Button>
                </div>
            </div>

            <DataTable
                columns={columns}
                data={paginatedData}
                loading={loading}
                pagingData={{
                    total: filteredData.length,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                }}
                onPaginationChange={handlePaginationChange}
            />
        </div>
    )
}

export default ActiveRoutesTable
