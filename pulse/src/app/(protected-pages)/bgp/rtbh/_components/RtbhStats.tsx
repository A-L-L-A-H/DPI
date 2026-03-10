import Card from '@/components/ui/Card'
import { RtbhStats } from '../_types'
import { HiShieldCheck, HiLightningBolt, HiServer, HiLockClosed } from 'react-icons/hi'

interface StatsProps {
    data: RtbhStats | null
    loading: boolean
}

const RtbhStatsWidget = ({ data, loading }: StatsProps) => {
    const stats = [
        {
            title: 'Total Blackholes',
            value: data?.route_count || 0,
            icon: <HiShieldCheck className="text-red-600 text-xl" />,
            bgColor: 'bg-red-100 dark:bg-red-500/20',
            textColor: 'text-red-600 dark:text-red-100',
            desc: 'Active mitigation rules'
        },
        {
            title: 'Dynamic Threats',
            value: data?.dynamic_routes_count || 0,
            icon: <HiLightningBolt className="text-amber-600 text-xl" />,
            bgColor: 'bg-amber-100 dark:bg-amber-500/20',
            textColor: 'text-amber-600 dark:text-amber-100',
            desc: 'Auto-expiring blocks'
        },
        {
            title: 'BGP Neighbors',
            value: `${data?.connected_peers || 0} / ${data?.peer_count || 0}`,
            icon: <HiServer className="text-blue-600 text-xl" />,
            bgColor: 'bg-blue-100 dark:bg-blue-500/20',
            textColor: 'text-blue-600 dark:text-blue-100',
            desc: 'Connected sessions'
        },
        {
            title: 'Static Blackholes',
            value: Math.max(0, (data?.route_count || 0) - (data?.dynamic_routes_count || 0)),
            icon: <HiLockClosed className="text-purple-600 text-xl" />,
            bgColor: 'bg-purple-100 dark:bg-purple-500/20',
            textColor: 'text-purple-600 dark:text-purple-100',
            desc: 'Permanent rules'
        }
    ]

    return (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {stats.map((stat, index) => (
                <Card key={index} className="hover:shadow-lg transition-shadow duration-300">
                    <div className="flex items-center justify-between">
                        <div>
                            <p className="text-xs font-semibold uppercase tracking-wider text-gray-500 mb-1">
                                {stat.title}
                            </p>
                            <h3 className="text-2xl font-bold">
                                {loading ? '...' : stat.value}
                            </h3>
                            <p className="text-xs text-gray-400 mt-1">{stat.desc}</p>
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

export default RtbhStatsWidget
