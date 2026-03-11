'use client'

import { useState, useEffect, useCallback } from 'react'
import Container from '@/components/shared/Container'
import TopTalkersChart from '../../_components/TopTalkersChart'
import { getTopSources, getTopDestinations, getTopPorts } from '../../_services/serverAction'
import { TopTalker } from '../../_types'
import Button from '@/components/ui/Button'
import { HiRefresh } from 'react-icons/hi'
import DataTable from '@/components/shared/DataTable'
import { ColumnDef } from '@tanstack/react-table'

const TopTalkersPage = () => {
    const [topSources, setTopSources] = useState<TopTalker[]>([])
    const [topDestinations, setTopDestinations] = useState<TopTalker[]>([])
    const [topPorts, setTopPorts] = useState<TopTalker[]>([])
    const [loading, setLoading] = useState(true)

    const fetchData = useCallback(async () => {
        setLoading(true)
        const [srcRes, dstRes, portRes] = await Promise.all([
            getTopSources(20),
            getTopDestinations(20),
            getTopPorts(20)
        ])

        if (srcRes.status === 'success' && srcRes.data) setTopSources(srcRes.data)
        if (dstRes.status === 'success' && dstRes.data) setTopDestinations(dstRes.data)
        if (portRes.status === 'success' && portRes.data) setTopPorts(portRes.data)
        setLoading(false)
    }, [])

    useEffect(() => {
        fetchData()
        const interval = setInterval(fetchData, 10000)
        return () => clearInterval(interval)
    }, [fetchData])

    const columns: ColumnDef<TopTalker>[] = [
        {
            header: 'Item',
            accessorKey: 'Item',
            cell: (props) => <span className="font-mono font-medium">{props.row.original.Item || 'Unknown'}</span>
        },
        {
            header: 'Count',
            accessorKey: 'Count',
            cell: (props) => <span className="font-semibold">{(props.row.original.Count || 0).toLocaleString()}</span>
        }
    ]

    return (
        <Container>
            <div className="flex flex-col gap-8">
                <div className="flex justify-between items-center">
                    <div>
                        <h3 className="mb-1">Top Talkers</h3>
                        <p className="text-gray-500 text-sm">Analyze top network consumers and services.</p>
                    </div>
                    <Button size="sm" icon={<HiRefresh />} onClick={fetchData} loading={loading}>
                        Refresh
                    </Button>
                </div>

                {/* Sources Section */}
                <div>
                    <h4 className="mb-4 text-blue-600">Top Sources</h4>
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <TopTalkersChart title="Source Traffic Distribution" data={topSources} color="#3b82f6" />
                        </div>
                        <div className="lg:col-span-1 bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-4 shadow-sm">
                            <DataTable columns={columns} data={topSources} loading={loading} pagingData={{ total: topSources.length, pageIndex: 1, pageSize: 10 }} />
                        </div>
                    </div>
                </div>

                {/* Destinations Section */}
                <div>
                    <h4 className="mb-4 text-green-600">Top Destinations</h4>
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <TopTalkersChart title="Destination Traffic Distribution" data={topDestinations} color="#10b981" />
                        </div>
                        <div className="lg:col-span-1 bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-4 shadow-sm">
                            <DataTable columns={columns} data={topDestinations} loading={loading} pagingData={{ total: topDestinations.length, pageIndex: 1, pageSize: 10 }} />
                        </div>
                    </div>
                </div>

                {/* Ports Section */}
                <div>
                    <h4 className="mb-4 text-purple-600">Top Ports</h4>
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                        <div className="lg:col-span-2">
                            <TopTalkersChart title="Port Usage Distribution" data={topPorts} color="#8b5cf6" />
                        </div>
                        <div className="lg:col-span-1 bg-white dark:bg-gray-800 rounded-xl border border-gray-200 dark:border-gray-700 p-4 shadow-sm">
                            <DataTable columns={columns} data={topPorts} loading={loading} pagingData={{ total: topPorts.length, pageIndex: 1, pageSize: 10 }} />
                        </div>
                    </div>
                </div>
            </div>
        </Container>
    )
}

export default TopTalkersPage
