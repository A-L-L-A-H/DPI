'use client'

import { useState } from 'react'
import Container from '@/components/shared/Container'
import Card from '@/components/ui/Card'
import Input from '@/components/ui/Input'
import Button from '@/components/ui/Button'
import { HiSearch, HiShieldCheck, HiExclamation, HiCheckCircle } from 'react-icons/hi'
import { analyzeIpAction } from '../../_services/serverAction'
import { TrafficStats } from '../../_types'
import Tag from '@/components/ui/Tag'
import toast from '@/components/ui/toast'
import Notification from '@/components/ui/Notification'
import Chart from '@/components/shared/Chart'
import { ApexOptions } from 'apexcharts'

const IpAnalyzerPage = () => {
    const [ip, setIp] = useState('')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<{
        client: TrafficStats & { risk_score: number },
        analysis: { risk_level: string, attack_count: number }
    } | null>(null)

    const handleAnalyze = async () => {
        if (!ip) return
        setLoading(true)
        setResult(null)

        const res = await analyzeIpAction(ip)
        if (res.status === 'success' && res.data?.success) {
            setResult(res.data.data)
        } else {
            toast.push(<Notification title="Not Found" type="danger">IP not found in active cache or invalid</Notification>)
        }
        setLoading(false)
    }

    const getRiskColor = (level: string) => {
        switch (level) {
            case 'high': return 'bg-red-100 text-red-600 border-red-200'
            case 'medium': return 'bg-amber-100 text-amber-600 border-amber-200'
            case 'low': return 'bg-green-100 text-green-600 border-green-200'
            default: return 'bg-gray-100 text-gray-600 border-gray-200'
        }
    }

    const chartSeries = result ? [
        result.client.TCPPackets,
        result.client.UDPPackets,
        result.client.ICMPPackets,
    ] : []

    const chartOptions: ApexOptions = {
        labels: ['TCP', 'UDP', 'ICMP'],
        colors: ['#3b82f6', '#f59e0b', '#10b981'],
        legend: { position: 'bottom' },
        dataLabels: { enabled: true },
    }

    return (
        <Container>
            <div className="max-w-4xl mx-auto">
                <div className="mb-8 text-center">
                    <h3 className="mb-2">IP Risk Analyzer</h3>
                    <p className="text-gray-500">Deep dive analysis for specific IP addresses.</p>
                </div>

                <Card className="mb-8">
                    <div className="flex gap-4">
                        <Input 
                            placeholder="Enter IP Address (e.g. 192.168.1.50)" 
                            value={ip}
                            onChange={(e) => setIp(e.target.value)}
                            prefix={<HiSearch className="text-lg" />}
                            onKeyDown={(e) => e.key === 'Enter' && handleAnalyze()}
                        />
                        <Button 
                            variant="solid" 
                            onClick={handleAnalyze} 
                            loading={loading}
                        >
                            Analyze
                        </Button>
                    </div>
                </Card>

                {result && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        {/* Risk Score Card */}
                        <Card className="flex flex-col justify-center items-center text-center p-6">
                            <h5 className="mb-4 text-gray-500 uppercase tracking-wide text-xs">Risk Assessment</h5>
                            <div className="mb-4">
                                <Tag className={`text-lg px-4 py-2 ${getRiskColor(result.analysis.risk_level)}`}>
                                    <span className="font-bold uppercase">{result.analysis.risk_level} RISK</span>
                                </Tag>
                            </div>
                            <div className="text-4xl font-bold mb-2">
                                {result.analysis.attack_count}
                            </div>
                            <p className="text-gray-400 text-sm">Detected Attacks</p>
                        </Card>

                        {/* Traffic Overview */}
                        <Card>
                            <h5 className="mb-4">Traffic Profile</h5>
                            <div className="space-y-4">
                                <div className="flex justify-between border-b border-gray-100 dark:border-gray-700 pb-2">
                                    <span className="text-gray-500">Total Packets (PPS)</span>
                                    <span className="font-mono font-bold">{result.client.PPS.toLocaleString()}</span>
                                </div>
                                <div className="flex justify-between border-b border-gray-100 dark:border-gray-700 pb-2">
                                    <span className="text-gray-500">Bandwidth (BPS)</span>
                                    <span className="font-mono font-bold">{(result.client.BPS / 1024 / 1024).toFixed(2)} Mbps</span>
                                </div>
                                <div className="flex justify-between border-b border-gray-100 dark:border-gray-700 pb-2">
                                    <span className="text-gray-500">Active Flows</span>
                                    <span className="font-mono font-bold">{result.client.Flows.toLocaleString()}</span>
                                </div>
                                <div className="flex justify-between border-b border-gray-100 dark:border-gray-700 pb-2">
                                    <span className="text-gray-500">Last Seen</span>
                                    <span className="font-mono text-sm">
                                        {new Date(result.client.LastSeen * 1000).toLocaleString()}
                                    </span>
                                </div>
                            </div>
                        </Card>

                        {/* Protocol Distribution */}
                        <Card>
                            <h5 className="mb-4">Protocol Distribution</h5>
                            <div className="h-[250px] flex justify-center">
                                <Chart
                                    type="donut"
                                    series={chartSeries}
                                    customOptions={chartOptions}
                                    height="100%"
                                    width="100%"
                                />
                            </div>
                        </Card>

                        {/* Anomaly Indicators */}
                        <Card>
                            <h5 className="mb-4">Anomaly Indicators</h5>
                            <div className="space-y-3">
                                <div className="flex justify-between items-center bg-gray-50 dark:bg-gray-800 p-3 rounded">
                                    <div className="flex items-center gap-2">
                                        <HiExclamation className="text-orange-500" />
                                        <span>SYN Packets</span>
                                    </div>
                                    <span className="font-bold">{result.client.SYNPackets.toLocaleString()}</span>
                                </div>
                                <div className="flex justify-between items-center bg-gray-50 dark:bg-gray-800 p-3 rounded">
                                    <div className="flex items-center gap-2">
                                        <HiExclamation className="text-purple-500" />
                                        <span>DNS Packets</span>
                                    </div>
                                    <span className="font-bold">{result.client.DNSPackets.toLocaleString()}</span>
                                </div>
                                <div className="flex justify-between items-center bg-gray-50 dark:bg-gray-800 p-3 rounded">
                                    <div className="flex items-center gap-2">
                                        <HiExclamation className="text-blue-500" />
                                        <span>NTP Packets</span>
                                    </div>
                                    <span className="font-bold">{result.client.NTPPackets.toLocaleString()}</span>
                                </div>
                            </div>
                        </Card>
                    </div>
                )}
            </div>
        </Container>
    )
}

export default IpAnalyzerPage
