import Card from '@/components/ui/Card'
import Tag from '@/components/ui/Tag'
import type { CheckDomainResponse } from '../../../_services/analysis'

type DomainIntelCardProps = {
    data: CheckDomainResponse
}

const DomainIntelCard = ({ data }: DomainIntelCardProps) => {
    return (
        <div className="space-y-6">
            <Card>
                <div className="flex items-center justify-between mb-4">
                    <h4 className="text-lg font-bold">{data.value}</h4>
                    <div className="flex gap-2">
                        {data.checks.fingerprinted && <Tag className="bg-blue-100 text-blue-600">Fingerprinted</Tag>}
                        {data.checks.threatMatch ? (
                            <Tag className="bg-red-100 text-red-600">Threat Detected</Tag>
                        ) : (
                            <Tag className="bg-emerald-100 text-emerald-600">Clean</Tag>
                        )}
                    </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div>
                        <h5 className="mb-2 text-gray-500 uppercase text-xs font-bold">Fingerprint</h5>
                        <div className="space-y-1">
                            <div className="flex justify-between border-b py-1">
                                <span className="text-gray-600">Application</span>
                                <span className="font-medium">{data.fingerprint.app || '-'}</span>
                            </div>
                            <div className="flex justify-between border-b py-1">
                                <span className="text-gray-600">Category</span>
                                <span className="font-medium">{data.fingerprint.category || '-'}</span>
                            </div>
                        </div>
                    </div>

                    <div>
                        <h5 className="mb-2 text-gray-500 uppercase text-xs font-bold">Threat Intelligence</h5>
                        {data.threat.totalCategories > 0 ? (
                            <div className="flex flex-wrap gap-2">
                                {data.threat.categories.map((cat) => (
                                    <Tag key={cat} className="bg-red-50 text-red-600 border-red-200">
                                        {cat}
                                    </Tag>
                                ))}
                            </div>
                        ) : (
                            <p className="text-gray-500 italic">No threats detected in blocklists.</p>
                        )}
                    </div>
                </div>
            </Card>

            {data.usage.totalQueries > 0 && (
                <Card title="Network Usage">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-6">
                        <div className="p-4 border rounded-lg bg-gray-50 dark:bg-gray-800">
                            <div className="text-gray-500 text-sm">Total Queries</div>
                            <div className="text-2xl font-bold text-indigo-600">
                                {data.usage.totalQueries.toLocaleString()}
                            </div>
                        </div>
                        <div className="p-4 border rounded-lg bg-gray-50 dark:bg-gray-800">
                            <div className="text-gray-500 text-sm">Unique Clients</div>
                            <div className="text-2xl font-bold text-teal-600">
                                {data.usage.uniqueSrcIPs.toLocaleString()}
                            </div>
                        </div>
                    </div>

                    <h5 className="mb-3 font-bold">Top Clients</h5>
                    <div className="overflow-x-auto">
                        <table className="w-full">
                            <thead>
                                <tr className="text-left text-gray-500 border-b">
                                    <th className="pb-2">Client IP</th>
                                    <th className="pb-2 text-right">Count</th>
                                    <th className="pb-2 text-right">Last Seen</th>
                                </tr>
                            </thead>
                            <tbody>
                                {data.usage.topSrcIPs.map((client, idx) => (
                                    <tr key={idx} className="border-b last:border-0">
                                        <td className="py-2 font-medium">{client.srcIP}</td>
                                        <td className="py-2 text-right">{client.count.toLocaleString()}</td>
                                        <td className="py-2 text-right">
                                            {client.lastSeen ? new Date(client.lastSeen).toLocaleString() : '-'}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>
            )}
        </div>
    )
}

export default DomainIntelCard
