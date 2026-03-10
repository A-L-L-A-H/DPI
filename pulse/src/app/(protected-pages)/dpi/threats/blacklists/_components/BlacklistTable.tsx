'use client'

import { useMemo, useEffect, useState } from 'react'
import DataTable from '@/components/shared/DataTable'
import Tag from '@/components/ui/Tag'
import type { ColumnDef, OnSortParam, CellContext } from '@/components/shared/DataTable'
import { getBlacklist, type BlacklistItem } from '../../../_services/threats'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'

const BlacklistTable = () => {
    const [data, setData] = useState<BlacklistItem[]>([])
    const [loading, setLoading] = useState(true)
    const [tableData, setTableData] = useState<{
        total: number
        pageIndex: number
        pageSize: number
    }>({
        total: 0,
        pageIndex: 1,
        pageSize: 10,
    })

    const fetchData = async (pageIndex: number, pageSize: number) => {
        setLoading(true)
        const response = await getBlacklist({
            page: pageIndex,
            limit: pageSize,
        })
        
        if (response.status === 'success' && response.data) {
            setData(response.data.data)
            setTableData(prev => ({
                ...prev,
                total: response.data!.pagination.total,
                pageIndex: response.data!.pagination.page,
                pageSize: response.data!.pagination.limit,
            }))
        } else {
            toast.push(
                <Notification title="Error" type="danger">
                    {response.message || 'Failed to fetch blacklist'}
                </Notification>
            )
        }
        setLoading(false)
    }

    useEffect(() => {
        fetchData(1, 10)
    }, [])

    const handlePaginationChange = (pageIndex: number) => {
        fetchData(pageIndex, tableData.pageSize)
    }

    const handleSelectChange = (pageSize: number) => {
        fetchData(1, pageSize)
    }

    const handleSort = ({ order, key }: OnSortParam) => {
        // API sorting implementation would go here if supported
        console.log({ order, key })
    }

    const columns: ColumnDef<BlacklistItem>[] = useMemo(
        () => [
            {
                header: 'Indicator',
                accessorKey: 'indicator',
                cell: (props) => {
                    return <span className="font-semibold">{props.row.original.indicator}</span>
                }
            },
            {
                header: 'Type',
                accessorKey: 'indicatorType',
                cell: (props) => {
                    const type = props.row.original.indicatorType
                    let color = 'bg-gray-100 text-gray-600'
                    if (type === 'ip') color = 'bg-blue-100 text-blue-600'
                    if (type === 'domain') color = 'bg-purple-100 text-purple-600'
                    if (type === 'cidr') color = 'bg-orange-100 text-orange-600'
                    
                    return (
                        <Tag className={`uppercase ${color}`}>
                            {type}
                        </Tag>
                    )
                }
            },
            {
                header: 'Category',
                accessorKey: 'category',
                cell: (props) => {
                    return (
                        <Tag className="bg-red-50 text-red-600 border-red-200">
                            {props.row.original.category}
                        </Tag>
                    )
                }
            },
            {
                header: 'Source',
                accessorKey: 'sourceType',
            },
            {
                header: 'Last Updated',
                accessorKey: 'lastUpdated',
                cell: (props) => {
                    const date = props.row.original.lastUpdated
                    return <span>{date ? new Date(date).toLocaleString() : '-'}</span>
                }
            },
        ],
        []
    )

    return (
        <DataTable
            columns={columns}
            data={data}
            loading={loading}
            pagingData={tableData}
            onPaginationChange={handlePaginationChange}
            onSelectChange={handleSelectChange}
            onSort={handleSort}
        />
    )
}

export default BlacklistTable
