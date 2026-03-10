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

            {/* Risk Breakdown */}
            {data.threatRiskBreakdown?.histogram && (
                <Card title="Threat Risk Breakdown">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <div>
                            <h5 className="mb-4 text-sm font-semibold text-gray-500 uppercase">Risk Level Distribution</h5>
                            <div className="space-y-3">
                                <div className="flex items-center justify-between">
                                    <span className="flex items-center gap-2">
                                        <span className="w-3 h-3 rounded-full bg-red-600"></span>
                                        Critical (85-100)
                                    </span>
                                    <span className="font-mono font-bold">{data.threatRiskBreakdown.histogram.critical_85_100}</span>
                                </div>
                                <div className="flex items-center justify-between">
                                    <span className="flex items-center gap-2">
                                        <span className="w-3 h-3 rounded-full bg-orange-500"></span>
                                        High (65-84)
                                    </span>
                                    <span className="font-mono font-bold">{data.threatRiskBreakdown.histogram.high_65_84}</span>
                                </div>
                                <div className="flex items-center justify-between">
                                    <span className="flex items-center gap-2">
                                        <span className="w-3 h-3 rounded-full bg-yellow-500"></span>
                                        Medium (40-64)
                                    </span>
                                    <span className="font-mono font-bold">{data.threatRiskBreakdown.histogram.medium_40_64}</span>
                                </div>
                                <div className="flex items-center justify-between">
                                    <span className="flex items-center gap-2">
                                        <span className="w-3 h-3 rounded-full bg-green-500"></span>
                                        Low (0-39)
                                    </span>
                                    <span className="font-mono font-bold">{data.threatRiskBreakdown.histogram.low_0_39}</span>
                                </div>
                            </div>
                        </div>
                        <div>
                            <h5 className="mb-4 text-sm font-semibold text-gray-500 uppercase">Top Risk Contributors</h5>
                            <div className="overflow-y-auto max-h-60">
                                <table className="w-full text-sm">
                                    <thead>
                                        <tr className="text-left text-gray-400 border-b">
                                            <th className="pb-1">Reason</th>
                                            <th className="pb-1 text-right">Avg Impact</th>
                                            <th className="pb-1 text-right">Hits</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {data.threatRiskBreakdown.topReasonContributors?.map((reason: any, idx: number) => (
                                            <tr key={idx} className="border-b last:border-0 border-gray-100 dark:border-gray-800">
                                                <td className="py-2 pr-2 font-medium truncate max-w-[200px]" title={reason.key}>
                                                    {reason.key}
                                                </td>
                                                <td className={`py-2 text-right font-mono ${reason.averageDelta > 0 ? 'text-red-500' : 'text-green-500'}`}>
                                                    {reason.averageDelta > 0 ? '+' : ''}{reason.averageDelta}
                                                </td>
                                                <td className="py-2 text-right text-gray-500">
                                                    {reason.hits}
                                                </td>
                                            </tr>
                                        ))}
                                        {(!data.threatRiskBreakdown.topReasonContributors || data.threatRiskBreakdown.topReasonContributors.length === 0) && (
                                            <tr>
                                                <td colSpan={3} className="py-4 text-center text-gray-400">No risk factors recorded</td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    </div>
                </Card>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <Card title="Top Applications">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Application</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topApps?.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                                        <td className="py-2 font-medium text-gray-900 dark:text-gray-100">
                                            {item.app || <span className="text-gray-400 italic">Unknown</span>}
                                        </td>
                                        <td className="py-2 text-right">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">{item.percent}%</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>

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

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <Card title="Top Countries">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Country</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topCountries?.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                                        <td className="py-2 font-medium">
                                            {item.country || <span className="text-gray-400 italic">Unknown</span>}
                                        </td>
                                        <td className="py-2 text-right">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">{item.percent}%</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>

                <Card title="Top ASNs">
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">ASN</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">%</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.topASNs?.map((item, idx) => (
                                    <tr key={idx} className="border-b last:border-0 hover:bg-gray-50 dark:hover:bg-gray-800/50">
                                        <td className="py-2">
                                            <div className="font-mono text-indigo-600">
                                                {item.asn ? `AS${item.asn}` : '-'}
                                            </div>
                                            <div className="text-xs text-gray-500 truncate max-w-[200px]" title={item.asnOrg || ''}>
                                                {item.asnOrg || <span className="italic">Unknown Org</span>}
                                            </div>
                                        </td>
                                        <td className="py-2 text-right align-top">{item.count.toLocaleString()}</td>
                                        <td className="py-2 text-right align-top">{item.percent}%</td>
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
