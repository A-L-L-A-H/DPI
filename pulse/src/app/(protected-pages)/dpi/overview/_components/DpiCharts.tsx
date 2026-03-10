'use client'

import Chart from '@/components/shared/Chart'
import Card from '@/components/ui/Card'
import type { ApexOptions } from 'apexcharts'

type DpiChartsProps = {
    queryData?: {
        queries: number[]
        timestamps: number[]
    }
    threatData?: {
        threats: number[]
        timestamps: number[]
    }
    categoryData?: {
        timestamps: number[]
        series: Array<{
            name: string
            data: number[]
        }>
    }
}

const DpiCharts = ({ queryData, threatData, categoryData }: DpiChartsProps) => {
    // Format timestamps to readable time
    const formatTime = (ts: number) => {
        return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    }

    // --- Query Volume Chart ---
    const querySeries = [
        {
            name: 'Queries',
            data: queryData?.queries || [],
        },
    ]
    const queryCategories = queryData?.timestamps.map(formatTime) || []

    const queryOptions: ApexOptions = {
        chart: {
            type: 'area',
            toolbar: { show: false },
            zoom: { enabled: false },
        },
        dataLabels: { enabled: false },
        stroke: { curve: 'smooth', width: 2 },
        xaxis: {
            categories: queryCategories,
            labels: { show: false }, // Hide x-labels to keep it clean, or show few
            axisBorder: { show: false },
            axisTicks: { show: false },
        },
        yaxis: { show: false },
        grid: { show: false, padding: { left: 0, right: 0, top: 0, bottom: 0 } },
        fill: {
            type: 'gradient',
            gradient: {
                shadeIntensity: 1,
                opacityFrom: 0.4,
                opacityTo: 0.1,
                stops: [0, 90, 100],
            },
        },
        colors: ['#4f46e5'], // Indigo-600
        tooltip: {
            x: { show: true },
        },
    }

    // --- Threat Volume Chart ---
    const threatSeries = [
        {
            name: 'Threats',
            data: threatData?.threats || [],
        },
    ]
    const threatCategories = threatData?.timestamps.map(formatTime) || []

    const threatOptions: ApexOptions = {
        ...queryOptions,
        colors: ['#dc2626'], // Red-600
        fill: {
            type: 'gradient',
            gradient: {
                shadeIntensity: 1,
                opacityFrom: 0.4,
                opacityTo: 0.1,
                stops: [0, 90, 100],
            },
        },
    }

    // --- Category Distribution Chart (Stacked Bar) ---
    // Top 5 categories only to avoid clutter
    const catSeries = (categoryData?.series || []).slice(0, 5)
    const catCategories = categoryData?.timestamps.map(formatTime) || []

    const catOptions: ApexOptions = {
        chart: {
            type: 'bar',
            stacked: true,
            toolbar: { show: false },
            zoom: { enabled: false },
        },
        plotOptions: {
            bar: {
                horizontal: false,
                columnWidth: '50%',
            },
        },
        dataLabels: { enabled: false },
        stroke: { width: 0 },
        xaxis: {
            categories: catCategories,
            labels: { 
                show: true,
                rotate: -45,
                style: { fontSize: '10px' }
            },
        },
        yaxis: { show: true },
        legend: { position: 'bottom' },
        colors: ['#3b82f6', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899'],
        grid: { show: true, borderColor: '#f3f4f6' },
    }

    return (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
            <Card className="flex flex-col">
                <h5 className="mb-4 text-gray-700 dark:text-gray-200">Traffic Volume (Last 60 mins)</h5>
                <div className="h-64">
                    {queryData && queryData.queries.length > 0 ? (
                        <Chart
                            type="area"
                            series={querySeries}
                            xAxis={queryCategories}
                            customOptions={queryOptions}
                            height={250}
                        />
                    ) : (
                        <div className="flex h-full items-center justify-center text-gray-400">
                            No traffic data available
                        </div>
                    )}
                </div>
            </Card>

            <Card className="flex flex-col">
                <h5 className="mb-4 text-gray-700 dark:text-gray-200">Threat Activity (Last 60 mins)</h5>
                <div className="h-64">
                    {threatData && threatData.threats.length > 0 ? (
                        <Chart
                            type="area"
                            series={threatSeries}
                            xAxis={threatCategories}
                            customOptions={threatOptions}
                            height={250}
                        />
                    ) : (
                        <div className="flex h-full items-center justify-center text-gray-400">
                            No threat data available
                        </div>
                    )}
                </div>
            </Card>

            {catSeries.length > 0 && (
                <Card className="col-span-1 lg:col-span-2 flex flex-col">
                    <h5 className="mb-4 text-gray-700 dark:text-gray-200">Top Categories Trend</h5>
                    <div className="h-80">
                        <Chart
                            type="bar"
                            series={catSeries}
                            xAxis={catCategories}
                            customOptions={catOptions}
                            height={300}
                        />
                    </div>
                </Card>
            )}
        </div>
    )
}

export default DpiCharts
