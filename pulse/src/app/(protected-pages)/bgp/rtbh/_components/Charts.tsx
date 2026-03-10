'use client'

import { useEffect, useState } from 'react'
import Chart from '@/components/shared/Chart'
import Card from '@/components/ui/Card'
import type { ApexOptions } from 'apexcharts'
import { RtbhStats } from '../_types'

interface ChartsProps {
    currentStats: RtbhStats | null
}

export const ThreatHistoryChart = ({ currentStats }: ChartsProps) => {
    // History State
    const [history, setHistory] = useState<{
        timestamps: string[]
        total: number[]
        dynamic: number[]
    }>({
        timestamps: [],
        total: [],
        dynamic: []
    })

    // Update history when stats change
    useEffect(() => {
        if (!currentStats) return

        const now = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
        
        setHistory(prev => {
            const newTimestamps = [...prev.timestamps, now]
            const newTotal = [...prev.total, currentStats.route_count]
            const newDynamic = [...prev.dynamic, currentStats.dynamic_routes_count]

            // Keep last 20 points
            if (newTimestamps.length > 20) {
                return {
                    timestamps: newTimestamps.slice(1),
                    total: newTotal.slice(1),
                    dynamic: newDynamic.slice(1)
                }
            }

            return {
                timestamps: newTimestamps,
                total: newTotal,
                dynamic: newDynamic
            }
        })
    }, [currentStats])

    const lineSeries = [
        {
            name: 'Total Blackholes',
            data: history.total
        },
        {
            name: 'Dynamic Threats',
            data: history.dynamic
        }
    ]

    const lineOptions: ApexOptions = {
        chart: {
            type: 'area',
            toolbar: { show: false },
            zoom: { enabled: false },
            animations: { enabled: true, dynamicAnimation: { speed: 1000 } }
        },
        stroke: { curve: 'smooth', width: 2, dashArray: [0, 5] },
        colors: ['#ef4444', '#f59e0b'], // Red, Amber
        fill: {
            type: 'gradient',
            gradient: {
                shadeIntensity: 1,
                opacityFrom: 0.4,
                opacityTo: 0.1,
                stops: [0, 90, 100]
            }
        },
        dataLabels: { enabled: false },
        xaxis: {
            categories: history.timestamps,
            tooltip: { enabled: false }
        },
        legend: { position: 'top' }
    }

    return (
        <Card className="h-full">
            <h5 className="mb-4">Threat Mitigation History</h5>
            <div className="h-[300px]">
                <Chart
                    type="area"
                    series={lineSeries}
                    xAxis={history.timestamps}
                    customOptions={lineOptions}
                    height="100%"
                />
            </div>
        </Card>
    )
}

export const CompositionChart = ({ currentStats }: ChartsProps) => {
    const staticCount = Math.max(0, (currentStats?.route_count || 0) - (currentStats?.dynamic_routes_count || 0))
    const dynamicCount = currentStats?.dynamic_routes_count || 0

    const doughnutSeries = [staticCount, dynamicCount]
    const doughnutLabels = ['Static List', 'Dynamic Threats']

    const doughnutOptions: ApexOptions = {
        labels: doughnutLabels,
        colors: ['#3b82f6', '#f59e0b'], // Blue, Amber
        legend: { position: 'bottom' },
        dataLabels: { enabled: false },
        plotOptions: {
            pie: {
                donut: {
                    size: '70%',
                    labels: {
                        show: true,
                        total: {
                            show: true,
                            label: 'Total',
                            formatter: () => (staticCount + dynamicCount).toString()
                        }
                    }
                }
            }
        }
    }

    return (
        <Card>
            <h5 className="mb-4">Blackhole Composition</h5>
            <div className="h-[200px] flex items-center justify-center">
                 <Chart
                    type="donut"
                    series={doughnutSeries}
                    customOptions={doughnutOptions}
                    height="100%"
                    width="100%"
                />
            </div>
        </Card>
    )
}
