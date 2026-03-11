'use client'

import { useState, useEffect, useCallback } from 'react'
import Container from '@/components/shared/Container'
import Card from '@/components/ui/Card'
import { getPipelineDiagnostics } from '../../_services/serverAction'
import { PipelineDiagnostics } from '../../_types'
import { HiChip, HiServer, HiDatabase, HiShieldCheck, HiRefresh } from 'react-icons/hi'
import Button from '@/components/ui/Button'
import Loading from '@/components/shared/Loading'

const DiagnosticsPage = () => {
    const [data, setData] = useState<PipelineDiagnostics | null>(null)
    const [loading, setLoading] = useState(true)

    const toNum = (v: any) => (typeof v === 'number' && isFinite(v) ? v : 0)
    const toLocale = (v: any) => toNum(v).toLocaleString()
    const toFixed = (v: any, d = 0) => toNum(v).toFixed(d)

    const fetchData = useCallback(async () => {
        setLoading(true)
        const res = await getPipelineDiagnostics()
        if (res.status === 'success' && res.data) {
            setData(res.data)
        }
        setLoading(false)
    }, [])

    useEffect(() => {
        fetchData()
        const interval = setInterval(fetchData, 5000)
        return () => clearInterval(interval)
    }, [fetchData])

    const getStatusColor = (status: boolean) => status ? 'text-green-500' : 'text-red-500'
    const getBgColor = (status: boolean) => status ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'

    if (!data && loading) return <div className="flex justify-center p-12"><Loading loading /></div>

    return (
        <Container>
            <div className="flex justify-between items-center mb-6">
                <div>
                    <h3 className="mb-1">System Diagnostics</h3>
                    <p className="text-gray-500">Real-time pipeline health and performance metrics.</p>
                </div>
                <Button size="sm" icon={<HiRefresh />} onClick={fetchData} loading={loading}>
                    Refresh
                </Button>
            </div>

            {data && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    {/* Collector Stats */}
                    <Card>
                        <div className="flex items-center gap-4 mb-4">
                            <div className={`p-3 rounded-full ${getBgColor(!!data.collector?.active)}`}>
                                <HiServer className={`text-2xl ${getStatusColor(!!data.collector?.active)}`} />
                            </div>
                            <div>
                                <h6 className="font-bold">Flow Collector</h6>
                                <span className={`text-xs font-bold uppercase ${getStatusColor(!!data.collector?.active)}`}>
                                    {data.collector?.active ? 'Running' : 'Stopped'}
                                </span>
                            </div>
                        </div>
                        <div className="space-y-2">
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Uptime</span>
                                <span className="font-mono">
                                    {Math.floor(toNum(data.collector?.uptime) / 3600)}h {Math.floor((toNum(data.collector?.uptime) % 3600) / 60)}m
                                </span>
                            </div>
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Packets Processed</span>
                                <span className="font-mono">{toLocale(data.collector?.packets_processed)}</span>
                            </div>
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Packets Dropped</span>
                                <span className="font-mono text-red-500">{toLocale(data.collector?.packets_dropped)}</span>
                            </div>
                        </div>
                    </Card>

                    {/* Parser Stats */}
                    <Card>
                        <div className="flex items-center gap-4 mb-4">
                            <div className={`p-3 rounded-full ${getBgColor(!!data.parser?.active)}`}>
                                <HiChip className={`text-2xl ${getStatusColor(!!data.parser?.active)}`} />
                            </div>
                            <div>
                                <h6 className="font-bold">Flow Parser</h6>
                                <span className={`text-xs font-bold uppercase ${getStatusColor(!!data.parser?.active)}`}>
                                    {data.parser?.active ? 'Running' : 'Stopped'}
                                </span>
                            </div>
                        </div>
                        <div className="space-y-2">
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Parsing Rate</span>
                                <span className="font-mono">{toFixed(data.parser?.parse_rate, 0)} flows/sec</span>
                            </div>
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Buffer Usage</span>
                                <div className="w-24 bg-gray-200 rounded-full h-2.5 dark:bg-gray-700 mt-1.5">
                                    <div className="bg-blue-600 h-2.5 rounded-full" style={{ width: `${toNum(data.parser?.buffer_usage)}%` }}></div>
                                </div>
                            </div>
                        </div>
                    </Card>

                     {/* Analyzer Stats */}
                     <Card>
                        <div className="flex items-center gap-4 mb-4">
                            <div className={`p-3 rounded-full ${getBgColor(!!data.analyzer?.active)}`}>
                                <HiDatabase className={`text-2xl ${getStatusColor(!!data.analyzer?.active)}`} />
                            </div>
                            <div>
                                <h6 className="font-bold">Traffic Analyzer</h6>
                                <span className={`text-xs font-bold uppercase ${getStatusColor(!!data.analyzer?.active)}`}>
                                    {data.analyzer?.active ? 'Running' : 'Stopped'}
                                </span>
                            </div>
                        </div>
                        <div className="space-y-2">
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Active Flows</span>
                                <span className="font-mono">{toLocale(data.analyzer?.active_flows)}</span>
                            </div>
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Cache Hit Rate</span>
                                <span className="font-mono">{toFixed(toNum(data.analyzer?.cache_hit_rate) * 100, 1)}%</span>
                            </div>
                        </div>
                    </Card>

                    {/* Detector Stats */}
                    <Card>
                        <div className="flex items-center gap-4 mb-4">
                            <div className={`p-3 rounded-full ${getBgColor(!!data.detector?.active)}`}>
                                <HiShieldCheck className={`text-2xl ${getStatusColor(!!data.detector?.active)}`} />
                            </div>
                            <div>
                                <h6 className="font-bold">Threat Detector</h6>
                                <span className={`text-xs font-bold uppercase ${getStatusColor(!!data.detector?.active)}`}>
                                    {data.detector?.active ? 'Running' : 'Stopped'}
                                </span>
                            </div>
                        </div>
                        <div className="space-y-2">
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Rules Loaded</span>
                                <span className="font-mono">{toLocale(data.detector?.rules_loaded)}</span>
                            </div>
                            <div className="flex justify-between text-sm">
                                <span className="text-gray-500">Threats Detected</span>
                                <span className="font-mono text-red-500 font-bold">{toLocale(data.detector?.threats_detected)}</span>
                            </div>
                        </div>
                    </Card>
                </div>
            )}
        </Container>
    )
}

export default DiagnosticsPage
