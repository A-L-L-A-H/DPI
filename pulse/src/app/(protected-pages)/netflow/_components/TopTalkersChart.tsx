'use client'

import Chart from '@/components/shared/Chart'
import Card from '@/components/ui/Card'
import { TopTalker } from '../_types'
import { ApexOptions } from 'apexcharts'

interface TopTalkersChartProps {
    data: TopTalker[]
    title: string
    color?: string
}

const TopTalkersChart = ({ data, title, color = '#3b82f6' }: TopTalkersChartProps) => {
    const series = [
        {
            name: 'Count',
            data: data.map(item => item.Count || 0)
        }
    ]

    const options: ApexOptions = {
        chart: {
            type: 'bar',
            toolbar: { show: false }
        },
        plotOptions: {
            bar: {
                horizontal: true,
                barHeight: '60%',
                borderRadius: 4
            }
        },
        dataLabels: { enabled: false },
        xaxis: {
            categories: data.map(item => item.Item || 'Unknown')
        },
        colors: [color],
        grid: {
            show: false,
            padding: { left: 0, right: 0 }
        }
    }

    return (
        <Card className="h-full">
            <h5 className="mb-4">{title}</h5>
            <div className="h-[250px]">
                <Chart
                    type="bar"
                    series={series}
                    xAxis={data.map(item => item.Item)}
                    customOptions={options}
                    height="100%"
                />
            </div>
        </Card>
    )
}

export default TopTalkersChart
