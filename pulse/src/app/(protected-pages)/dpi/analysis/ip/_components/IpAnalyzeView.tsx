import Card from '@/components/ui/Card'
import Tag from '@/components/ui/Tag'
import type { AnalyzeIpResponse } from '../../../_services/analysis'
import Link from 'next/link'

type IpAnalyzeViewProps = {
    data: AnalyzeIpResponse
}

const IpAnalyzeView = ({ data }: IpAnalyzeViewProps) => {
    return (
        <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Card>
                    <div className="text-gray-500 font-medium">Total Queries</div>
                    <div className="text-2xl font-bold text-indigo-600">
                        {data.totalQueries.toLocaleString()}
                    </div>
                </Card>
                <Card>
                    <div className="text-gray-500 font-medium">Threat Events</div>
                    <div className="text-2xl font-bold text-red-600">
                        {data.threatOverview.totalEvents.toLocaleString()}
                    </div>
                </Card>
                <Card>
                    <div className="text-gray-500 font-medium">Last Seen</div>
                    <div className="text-lg font-bold">
                        {new Date(data.lastSeen).toLocaleString()}
                    </div>
                </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <Card title="Top Categories">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Category</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topCategories?.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                                        <td className="py-2">
                                            <Link href={`/dpi/analysis/category/${encodeURIComponent(item.category)}`} className="font-medium text-indigo-600 hover:underline">
                                                {item.category}
                                            </Link>
                                        </td>
                                        <td className="py-2 text-right">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">{item.percent}%</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>

                <Card title="Top Domains">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Domain</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topDomains.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                                        <td className="py-2">
                                            <Link href={`/dpi/analysis/domain?domain=${item.domain}`} className="font-medium text-indigo-600 hover:underline break-all">
                                                {item.domain}
                                            </Link>
                                            {item.category && (
                                                <div className="text-xs text-gray-500">{item.category}</div>
                                            )}
                                        </td>
                                        <td className="py-2 text-right">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">{item.percent}%</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>
            </div>

            <div className="grid grid-cols-1 gap-6">
                <Card title="Top Destinations">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Destination IP</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topDstIPs.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0">
                                        <td className="py-2">
                                            <div className="font-medium">{item.dstIP}</div>
                                            {item.country && (
                                                <span className="text-xs text-gray-500">{item.country}</span>
                                            )}
                                        </td>
                                        <td className="py-2 text-right">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">{item.percent}%</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>
            </div>
        </div>
    )
}

export default IpAnalyzeView
