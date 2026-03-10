import Card from '@/components/ui/Card'
import { DashboardStats } from '../_types'
import { HiChartBar, HiUserGroup, HiServer } from 'react-icons/hi'
import { format } from 'date-fns'

interface StatsWidgetProps {
    data: DashboardStats | null
    loading: boolean
}

const StatsWidget = ({ data, loading }: StatsWidgetProps) => {
    // Calculate aggregates from stats map
    let totalPPS = 0
    let totalBPS = 0
    let totalFlows = 0

    if (data?.stats) {
        Object.values(data.stats).forEach(stat => {
            totalPPS += stat.PPS
            totalBPS += stat.BPS
            totalFlows += stat.Flows
        })
    }

    const formatBytes = (bytes: number) => {
        if (bytes === 0) return '0 B'
        const k = 1024
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
        const i = Math.floor(Math.log(bytes) / Math.log(k))
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
    }

    const stats = [
        {
            title: 'Active Sources',
            value: data?.total_active_sources || 0,
            icon: <HiUserGroup className="text-blue-600 text-xl" />,
            bgColor: 'bg-blue-100 dark:bg-blue-500/20',
        },
        {
            title: 'Total Bandwidth',
            value: formatBytes(totalBPS) + '/s',
            icon: <HiChartBar className="text-green-600 text-xl" />,
            bgColor: 'bg-green-100 dark:bg-green-500/20',
        },
        {
            title: 'Total Flows',
            value: totalFlows.toLocaleString(),
            icon: <HiServer className="text-purple-600 text-xl" />,
            bgColor: 'bg-purple-100 dark:bg-purple-500/20',
        },
    ]

    return (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {stats.map((stat, index) => (
                <Card key={index}>
                    <div className="flex items-center justify-between">
                        <div>
                            <p className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-1">
                                {stat.title}
                            </p>
                            <h3 className="text-2xl font-bold">
                                {loading ? '...' : stat.value}
                            </h3>
                        </div>
                        <div className={`p-3 rounded-full ${stat.bgColor}`}>
                            {stat.icon}
                        </div>
                    </div>
                </Card>
            ))}
        </div>
    )
}

export default StatsWidget
